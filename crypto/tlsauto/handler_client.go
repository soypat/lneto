package tlsauto

import (
	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// handlerFlags are a HandlerClient's one-bit states.
type handlerFlags uint8

const (
	flagCCS        handlerFlags = 1 << iota // A ChangeCipherSpec was dropped this handshake.
	flagPeerClosed                          // The peer sent close_notify.
	flagClosed                              // Close was called.
)

// sizeAlertRecord fits an alert record sealed with any TLS 1.3 AEAD: header, alert, content type and tag.
const sizeAlertRecord = tlsraw.SizeHeaderRecord + 2 + 1 + tlsraw.SizeAEADTag

// HandlerClient is client side of TLS 1.3 connection, the TLS counterpart to tcp.Handler.
// It operates on received records and callers hand byte slices for it to write into.
// Not safe for concurrent use nor for copying. TODO: [Conn/ConnClient] provides safe concurrent use.
type HandlerClient struct {
	hs   clientHandshake        // Handshake, ConnResources' instances and HandshakeBuf.
	keys recordKeys             // Record protection, both directions.
	hr   tlsraw.HandshakeReader // Reassembles messages in HandshakeBuf's first half; Discard-only once done.
	// The first failure, until Reset: its alert, sent or received per side; failed when side is not SideOK.
	alert tlsraw.AlertDescription
	side  AlertSide
	flags handlerFlags
	// cause is the local error behind alert: an interface's error or a local limit.
	// nil when the alert says it all.
	cause error
	// alertLen bytes of alertRec are the alert or close_notify owed to the peer. They are sealed
	// when the failure or Close happens, so every key is wiped then, not after a later Send.
	alertLen uint8
	alertRec [sizeAlertRecord]byte
}

// Reset wipes keys, instances, HandshakeBuf, the failure and any alert still owed, leaving h
// zeroed. Valid in any state.
func (h *HandlerClient) Reset() {
	h.wipe()
	h.cause, h.alert, h.side, h.flags = nil, 0, SideOK, 0
	h.alertLen = 0
	clear(h.alertRec[:])
}

// Configure validates cfg and res and takes res. Valid unconfigured or zeroed.
func (h *HandlerClient) Configure(cfg *Config, res ConnResources) error {
	if h.ended() {
		return lneto.ErrBadState
	} else if err := h.hs.configure(cfg, res); err != nil {
		return err
	}
	h.hr.Reset(h.hs.reassemblyBuf())
	return nil
}

// Open writes the ClientHello record into dst and starts the handshake. Valid zeroed.
// A dst shorter than MinSendBuffer returns [lneto.ErrShortBuffer] and changes nothing.
func (h *HandlerClient) Open(dst []byte) (n int, err error) {
	if h.ended() || !h.hs.ready() {
		return 0, lneto.ErrBadState
	} else if len(dst) < h.MinSendBuffer() {
		return 0, lneto.ErrShortBuffer
	}
	var e tlsraw.Encoder
	e.Reset(dst, 0)
	if alert, side := h.hs.writeHello(&e); side != SideOK {
		return 0, h.fail(alert, SideLocal, h.hs.localErr()) // Nothing reached the peer: no alert to send.
	}
	return e.Len(), nil
}

// Recv handles the record at the start of b, decrypting it in place. It returns n, the record's
// length, which the caller discards; n == 0 with a nil error means b holds no whole record yet.
// app is application data, a view of b[:n]: the caller reads it, then clears b[:n] before
// discarding. Every other record is cleared by Recv itself. A close_notify returns io.EOF.
// Valid once opened, until a failure or Close.
func (h *HandlerClient) Recv(b []byte) (n int, app []byte, err error) {
	if h.ended() || !h.hs.running() && !h.hs.done() {
		return 0, nil, lneto.ErrBadState
	}
	ct, _, n, err := tlsraw.NextRecord(b)
	if err == lneto.ErrInvalidLengthField || n > h.MinRecvBuffer() {
		return 0, nil, h.fail(tlsraw.AlertRecordOverflow, SideSent, nil) // Refused from the header, before waiting on the body.
	} else if err != nil {
		return 0, nil, nil // Truncated: b holds no whole record yet.
	}
	if !h.keys.in.HasKeys() && ct != tlsraw.ContentTypeHandshake && ct != tlsraw.ContentTypeAlert &&
		ct != tlsraw.ContentTypeChangeCipherSpec {
		return 0, nil, h.fail(tlsraw.AlertUnexpectedMessage, SideSent, nil)
	}
	return 0, nil, lneto.ErrUnsupported // TODO(E2): handshake, ChangeCipherSpec and alert records.
}

// Send writes what h owes the peer into dst: the client's last flight once the server's
// Finished is verified, or the alert of a failure or Close, written once. It returns 0, nil
// when nothing is owed. Once failed, every call also returns the failure. Valid once opened.
func (h *HandlerClient) Send(dst []byte) (n int, err error) {
	if !h.ended() && !h.hs.running() && !h.hs.done() {
		return 0, lneto.ErrBadState
	} else if h.alertLen > 0 {
		if len(dst) < int(h.alertLen) {
			return 0, lneto.ErrShortBuffer
		}
		n = copy(dst, h.alertRec[:h.alertLen])
		clear(h.alertRec[:])
		h.alertLen = 0
		return n, h.failErr()
	} else if h.ended() {
		return 0, h.failErr()
	} else if h.hs.wantFlight() {
		return 0, lneto.ErrUnsupported // TODO(E2): the client's last flight.
	}
	return 0, nil
}

// Seal seals plaintext p as application data records into dst, as much of p as fits.
// It returns the bytes written to dst and of p consumed. Valid connected.
func (h *HandlerClient) Seal(dst, p []byte) (n, np int, err error) {
	if h.ended() || !h.hs.done() {
		return 0, 0, lneto.ErrBadState
	}
	return 0, 0, lneto.ErrUnsupported // TODO(E3): application data.
}

// Close owes the peer a close_notify when connected, then wipes every key and secret at once.
// Send flushes the close_notify; Reset is required before Open. Valid once opened.
func (h *HandlerClient) Close() error {
	if h.ended() || !h.hs.running() && !h.hs.done() {
		return lneto.ErrBadState
	} else if h.hs.done() {
		h.alertLen = h.sealAlert(tlsraw.AlertCloseNotify)
	}
	h.flags |= flagClosed
	h.wipe()
	return nil
}

// ErrReason returns the failure that ended h, nil if none, and the alert behind it.
// err is the local cause when there is one, such as the Verifier's rejection, else the alert.
func (h *HandlerClient) ErrReason() (alert tlsraw.AlertDescription, side AlertSide, err error) {
	return h.alert, h.side, h.failErr()
}

// HandshakeDone reports the handshake completed and h is neither failed nor closed.
func (h *HandlerClient) HandshakeDone() bool { return !h.ended() && h.hs.done() }

// ALPN returns Config.ALPN once the server selected it, else "".
func (h *HandlerClient) ALPN() string { return h.hs.alpnProtocol() }

// MinRecvBuffer is the largest record Recv takes whole: b must be able to grow this long.
// 0 before Configure.
func (h *HandlerClient) MinRecvBuffer() int {
	if !h.hs.configured() {
		return 0
	}
	return tlsraw.SizeHeaderRecord + h.hs.maxRecord() + recordSlack
}

// MinSendBuffer is the smallest dst Open and Send take: the largest of the sealed ClientHello,
// the sealed client flight and a sealed alert. 0 before Configure.
func (h *HandlerClient) MinSendBuffer() int {
	if !h.hs.configured() {
		return 0
	}
	return max(h.hs.sendBound(), sizeAlertRecord)
}

// ended reports a failure or Close: only Send, the queries and Reset remain.
func (h *HandlerClient) ended() bool { return h.side != SideOK || h.flags&flagClosed != 0 }

// failErr is the error h reports once failed: the cause, else the alert. nil if not failed.
func (h *HandlerClient) failErr() error { return failErr(h.alert, h.side, h.cause) }

// fail records the failure, seals the alert owed when side is SideSent with the keys left, then
// wipes every secret. An alert that cannot be sealed is recorded SideLocal. It returns failErr.
// side must be a failure's: SideOK panics.
func (h *HandlerClient) fail(alert tlsraw.AlertDescription, side AlertSide, cause error) error {
	if side == SideOK {
		panic("tlsauto: handler failed with SideOK")
	} else if side == SideSent {
		h.alertLen = h.sealAlert(alert)
		if h.alertLen == 0 {
			side = SideLocal
		}
	}
	h.alert, h.side, h.cause = alert, side, cause
	h.wipe()
	return h.failErr()
}

// wipe wipes record keys, every instance and both halves of HandshakeBuf.
func (h *HandlerClient) wipe() {
	h.hs.reset(&h.keys)
	buf := h.hs.reassemblyBuf()
	clear(buf) // hr holds no buffer once the handshake is done.
	h.hr.Reset(buf)
}

// sealAlert writes the alert record of desc into alertRec, sealed when keys.out is installed,
// and returns its length: 0 when it cannot be sealed, as when the sequence is exhausted.
func (h *HandlerClient) sealAlert(desc tlsraw.AlertDescription) uint8 {
	level := tlsraw.AlertLevelFatal
	if desc == tlsraw.AlertCloseNotify {
		level = tlsraw.AlertLevelWarning
	}
	var e tlsraw.Encoder
	e.Reset(h.alertRec[:], 0)
	rec := e.StartRecord(tlsraw.ContentTypeAlert)
	e.Uint8(uint8(level))
	e.Uint8(uint8(desc))
	if h.keys.out.HasKeys() {
		e.SealRecord(&h.keys.out, rec, tlsraw.ContentTypeAlert)
	} else {
		e.EndRecord(rec)
	}
	if e.Err() != nil {
		clear(h.alertRec[:])
		return 0
	}
	return uint8(e.Len())
}
