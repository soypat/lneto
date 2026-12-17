package websocket

import (
	"encoding/binary"
	"io"
	"math"
	"net"

	"github.com/soypat/lneto"
)

// Config configures a [Handler].
type Config struct {
	// Entropy fills dst with randomness, returning n=len(dst) or an error. It should be a high-entropy source.
	// Frames are masked with 4 bytes of it each. Required for [RoleClient], unused by [RoleServer].
	Entropy func(dst []byte) (n int, err error)
}

// Handler is either side of a websocket connection past its opening handshake, with neither I/O nor buffers for it.
// [Handler.Recv] takes what is received, [Handler.Seal] makes frames of messages and [Handler.Send] writes control frames owed.
// Handler automatically takes care of incoming Ping and Close frames.
//
// Not safe for concurrent use. The zero value needs no [Handler.Configure] to open as [RoleServer].
type Handler struct {
	entropy func(dst []byte) (n int, err error)
	err     error // Ended h, nil while it goes on.
	// rx is the last data frame received, less the payload handled:
	// PayloadLength is what is left of it and MaskKey is rotated to match.
	rx        Header
	pingSent  uint32     // Key of the last ping.
	pingAcked uint32     // Key of the last ping the peer answered.
	owedClose StatusCode // Status to send the Close frame owed with, 0 if none is.
	peerClose StatusCode // Status of the Close frame received, 0 if none was.
	role      Role       // Set while open.
	// rxMsg and txMsg are the type of the message being received and of that being sent in fragments.
	// Either FrameText or FrameBinary during normal functioning, FrameContinuation if there is none.
	rxMsg, txMsg FrameType
	owedPong     bool
	owedPing     bool
	closeSent    bool
	ctlLen       uint8
	ctl          [MaxControlPayload]byte // Payload of the pong owed, then the reason of the Close frame received.
	keyScratch   [sizeMaskKey]byte       // Argument to entropy. A field since it would otherwise escape on every frame.
}

// Configure sets the settings of h, which [Handler.Reset] keeps. Valid unless open.
func (h *Handler) Configure(cfg Config) error {
	if h.role != roleUndefined {
		return lneto.ErrBadState
	}
	h.entropy = cfg.Entropy
	return nil
}

// Open is meant to be called on opening a new connection, once its opening handshake is done.
// [Handler.Reset] h before opening another.
func (h *Handler) Open(role Role) error {
	switch {
	case h.role != roleUndefined:
		return lneto.ErrBadState
	case role != RoleServer && (role != RoleClient || h.entropy == nil):
		return lneto.ErrInvalidConfig
	}
	h.role = role
	return nil
}

// Reset deletes previous connection state, readying h to open a new connection.
func (h *Handler) Reset() {
	*h = Handler{entropy: h.entropy}
}

// Err returns the error that ended h because the peer broke the protocol, nil if it did not.
func (h *Handler) Err() error { return h.err }

// Recv handles the frame at b's start, or what follows of one received in part, in place. n is the bytes read to discard,
// 0 if b needs more to hold a header or control frame whole, which [MinBufferSize] fits.
// app is message data received, unmasked: a view of b[:n]. op is the type of its message, [FrameText] or [FrameBinary], and
// done is set with the last of it, for which app may be empty. op is [FrameContinuation] if b is at no message frame, i.e. at a ping.
// Call [Handler.Send] after. Errors:
//   - [io.EOF] once the peer sent a Close frame. See [Handler.CloseStatus].
//   - [StatusCode] once the peer broke the protocol, as [Handler.Err] tells from then on.
//   - [lneto.ErrBadState] if not open.
func (h *Handler) Recv(b []byte) (n int, app []byte, op FrameType, done bool, err error) {
	switch {
	case h.role == roleUndefined:
		return 0, nil, 0, false, lneto.ErrBadState
	case h.err != nil:
		return 0, nil, 0, false, h.err
	case h.peerClose != 0:
		return 0, nil, 0, false, io.EOF
	}
	if h.rx.PayloadLength == 0 {
		var hdr Header
		hdr, n, err = ParseHeader(b)
		if err == lneto.ErrTruncatedFrame {
			return 0, nil, 0, false, nil
		} else if err != nil || hdr.Rsv != 0 || hdr.Masked != (h.role == RoleServer) {
			return 0, nil, 0, false, h.fail(StatusProtocolError)
		} else if hdr.Type.IsControl() {
			end := n + int(hdr.PayloadLength)
			if len(b) < end {
				return 0, nil, 0, false, nil
			}
			maskWS(hdr.MaskKey, b[n:end])
			return end, nil, 0, false, h.recvControl(hdr.Type, b[n:end])
		} else if (hdr.Type == FrameContinuation) != (h.rxMsg != FrameContinuation) {
			return 0, nil, 0, false, h.fail(StatusProtocolError) // Continues no message or starts one within another.
		} else if h.rxMsg == FrameContinuation {
			h.rxMsg = hdr.Type
		}
		h.rx = hdr
	}
	app = b[n:]
	if uint64(len(app)) > h.rx.PayloadLength {
		app = app[:h.rx.PayloadLength]
	}
	h.rx.MaskKey = maskWS(h.rx.MaskKey, app)
	h.rx.PayloadLength -= uint64(len(app))
	op = h.rxMsg
	done = h.rx.Fin && h.rx.PayloadLength == 0
	if done {
		h.rxMsg = FrameContinuation
	}
	return n + len(app), app, op, done, nil
}

func (h *Handler) recvControl(op FrameType, payload []byte) error {
	switch op {
	case FramePing:
		// Replaces pending ping with new ping.
		h.ctlLen = uint8(copy(h.ctl[:], payload))
		h.owedPong = true

	case FramePong:
		// Any other pong is unsolicited, which is no error.
		if len(payload) == 4 {
			key := binary.BigEndian.Uint32(payload)
			if int32(h.pingSent-key) >= 0 && int32(key-h.pingAcked) > 0 {
				h.pingAcked = key
			}
		}

	case FrameClose:
		status := StatusNoStatusRcvd
		if len(payload) > 0 {
			if len(payload) < 2 {
				return h.fail(StatusProtocolError)
			}
			status = StatusCode(binary.BigEndian.Uint16(payload))
			if !status.isSendable() {
				return h.fail(StatusProtocolError)
			}
			payload = payload[2:]
		}
		h.ctlLen = uint8(copy(h.ctl[:], payload))
		h.peerClose = status
		h.oweClose(status)
		return io.EOF

	default:
		panic("unknown control FrameType") // This should be unreachable.
	}
	return nil
}

// fail ends h because the peer broke the protocol and returns status, which the peer is to be told.
func (h *Handler) fail(status StatusCode) error {
	h.err = status
	h.oweClose(status)
	return h.err
}

// oweClose has the next frame sent be a Close frame unless it was sent already. Any pong or ping owed is never sent.
func (h *Handler) oweClose(status StatusCode) {
	if !h.closeSent {
		h.owedClose = status
	}
}

// Seal writes to dst a frame with as much of p as fits, np bytes, masked if h is to. p is not modified and must not overlap dst.
// Call with what remains of p until none does, which ends the message if fin is set. If not, the message goes on with the next
// call, whose op must be the same: either [FrameText] or [FrameBinary].
//
// This implementation does not check if text is valid UTF-8. This can be done
// with the unicode/utf8 Valid function.
func (h *Handler) Seal(dst, p []byte, op FrameType, fin bool) (n, np int, err error) {
	if err = h.sendable(); err != nil {
		return 0, 0, err
	} else if op != FrameText && op != FrameBinary {
		return 0, 0, lneto.ErrInvalidField
	} else if h.txMsg != FrameContinuation && h.txMsg != op {
		return 0, 0, lneto.ErrBadState
	}
	np = fitPayload(len(dst), len(p), h.role == RoleClient)
	if np < 0 || np == 0 && len(p) > 0 {
		return 0, 0, lneto.ErrShortBuffer
	}
	hdr := Header{Type: op, Fin: fin && np == len(p), PayloadLength: uint64(np)}
	if h.txMsg != FrameContinuation {
		hdr.Type = FrameContinuation
	}
	key, n, err := h.putHeader(dst, hdr)
	if err != nil {
		return 0, 0, err
	}
	h.txMsg = op
	if hdr.Fin {
		h.txMsg = FrameContinuation
	}
	copy(dst[n:], p[:np])
	maskWS(key, dst[n:n+np])
	return n + np, np, nil
}

// fitPayload returns how many bytes of payload to put in size bytes after their header, which grows with them.
// Negative if not even the header fits.
func fitPayload(size, payload int, masked bool) int {
	if masked {
		size -= sizeMaskKey
	}
	n := min(payload, size-2)
	if n > 125 {
		n = min(payload, size-(2+2))
	}
	if n > math.MaxUint16 {
		n = min(payload, size-(2+8))
	}
	return n
}

// Send writes the next control frame owed to the peer into dst: a Close frame, a pong or a ping.
// Call until it returns 0. A dst of [MinBufferSize] fits any. Nothing is owed after a Close frame.
func (h *Handler) Send(dst []byte) (n int, err error) {
	switch {
	case h.role == roleUndefined:
		return 0, lneto.ErrBadState
	case h.owedClose != 0:
		return h.putClose(dst, h.owedClose, "")
	case h.closeSent:
		return 0, nil
	case h.owedPong:
		n, err = h.putControl(dst, FramePong, h.ctl[:h.ctlLen])
		h.owedPong = err != nil
	case h.owedPing:
		var key [4]byte
		binary.BigEndian.PutUint32(key[:], h.pingSent)
		n, err = h.putControl(dst, FramePing, key[:])
		h.owedPing = err != nil
	}
	return n, err
}

// owes returns true if Send has something to write.
func (h *Handler) owes() bool {
	return h.owedClose != 0 || !h.closeSent && (h.owedPong || h.owedPing)
}

// PingStart has the next Send write a ping. key identifies it in [Handler.PingDone].
// Pings not sent yet are merged: the peer answers them all at once.
func (h *Handler) PingStart() (key uint32, err error) {
	if err = h.sendable(); err != nil {
		return 0, err
	}
	h.pingSent++
	h.owedPing = true
	return h.pingSent, nil
}

// PingDone returns true once the peer answered the ping PingStart returned key for, or a later one.
// An error means it will not: [lneto.ErrNoSuchResource] if there was no such ping.
func (h *Handler) PingDone(key uint32) (done bool, err error) {
	switch {
	case int32(h.pingSent-key) < 0:
		return false, lneto.ErrNoSuchResource
	case int32(h.pingAcked-key) >= 0:
		return true, nil
	case h.peerClose != 0:
		return false, net.ErrClosed
	}
	return false, h.err
}

// Close writes a Close frame to dst, after which h sends nothing more. Recv goes on until the Close frame of the peer.
// If that came first what is written is the answer owed to it and arguments are ignored.
// status is one that can be sent in a close message and reason at most 123 bytes.
func (h *Handler) Close(dst []byte, status StatusCode, reason string) (n int, err error) {
	switch {
	case h.role == roleUndefined:
		return 0, lneto.ErrBadState
	case h.closeSent:
		return 0, net.ErrClosed
	case h.owedClose != 0:
		return h.Send(dst)
	case !status.isSendable():
		return 0, lneto.ErrInvalidField
	case len(reason) > maxCloseReason:
		return 0, lneto.ErrInvalidLengthField
	}
	return h.putClose(dst, status, reason)
}

// CloseStatus returns the status and reason of the Close frame received, 0 if none was and
// [StatusNoStatusRcvd] if it had none. reason is a view of h's memory, valid until Reset.
func (h *Handler) CloseStatus() (status StatusCode, reason []byte) {
	if h.peerClose == 0 {
		return 0, nil
	}
	return h.peerClose, h.ctl[:h.ctlLen]
}

// sendable returns the reason h may not send messages nor pings, nil if it may.
func (h *Handler) sendable() error {
	switch {
	case h.role == roleUndefined:
		return lneto.ErrBadState
	case h.err != nil:
		return h.err
	case h.closeSent || h.peerClose != 0:
		return net.ErrClosed
	}
	return nil
}

// putClose writes a Close frame to dst, without status if it is [StatusNoStatusRcvd].
func (h *Handler) putClose(dst []byte, status StatusCode, reason string) (n int, err error) {
	hdr := Header{Type: FrameClose, Fin: true}
	if status != StatusNoStatusRcvd {
		hdr.PayloadLength = uint64(2 + len(reason))
	}
	key, n, err := h.putHeader(dst, hdr)
	if err != nil {
		return 0, err
	}
	payload := dst[n : n+int(hdr.PayloadLength)]
	if len(payload) > 0 {
		binary.BigEndian.PutUint16(payload, uint16(status))
		copy(payload[2:], reason)
		maskWS(key, payload)
	}
	h.closeSent = true
	h.owedClose = 0
	return n + len(payload), nil
}

// putControl writes a ping or pong to dst.
func (h *Handler) putControl(dst []byte, op FrameType, payload []byte) (n int, err error) {
	key, n, err := h.putHeader(dst, Header{Type: op, Fin: true, PayloadLength: uint64(len(payload))})
	if err != nil {
		return 0, err
	}
	copy(dst[n:], payload)
	maskWS(key, dst[n:n+len(payload)])
	return n + len(payload), nil
}

// putHeader writes hdr to dst and returns the key to mask its payload with, 0 if h is not to.
// dst must fit the payload too.
func (h *Handler) putHeader(dst []byte, hdr Header) (key uint32, n int, err error) {
	hdr.Masked = h.role == RoleClient
	if len(dst) < hdr.Size()+int(hdr.PayloadLength) {
		return 0, 0, lneto.ErrShortBuffer
	}
	if hdr.Masked {
		n, err = h.entropy(h.keyScratch[:])
		if err != nil {
			return 0, 0, err
		} else if n != len(h.keyScratch) {
			return 0, 0, lneto.ErrMismatchLen
		}
		hdr.MaskKey = binary.BigEndian.Uint32(h.keyScratch[:])
	}
	n, err = hdr.Put(dst)
	return hdr.MaskKey, n, err
}
