package tlsauto

import (
	"io"
	"net"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

const (
	// sizeAlertRecord fits an alert record sealed with any TLS 1.3 AEAD: header, alert, content type and tag.
	sizeAlertRecord = tlsraw.SizeHeaderRecord + 2 + 1 + tlsraw.SizeAEADTag
	// sizeKeyUpdateRecord fits a sealed KeyUpdate record: header, message, content type and tag.
	sizeKeyUpdateRecord = tlsraw.SizeHeaderRecord + tlsraw.SizeHeaderHandshake + 1 + 1 + tlsraw.SizeAEADTag
	// keyUpdateAfter is the records sealed under one key before Seal updates it, below the 2^24.5
	// of AES-GCM, RFC 8446 5.5, and applied to every suite.
	keyUpdateAfter = 1 << 24
)

// HandlerClient is client side of TLS 1.3 connection, the TLS counterpart to tcp.Handler.
// It operates on received records and callers hand byte slices for it to write into.
// Not safe for concurrent use nor for copying. [Conn] provides safe concurrent use.
type HandlerClient struct {
	hs   clientHandshake        // Handshake, ConnResources' instances and HandshakeBuf.
	keys recordKeys             // Record protection, both directions. A wiped half is a closed one.
	hr   tlsraw.HandshakeReader // hs.recvBuf: handshake messages, then post-handshake ones.
	// The first failure, until Reset. nil when h ended without failure.
	err   error
	alert tlsraw.AlertDescription // Alert behind err, sent or received per side.
	side  AlertSide
	// oweKeyUpdate is a KeyUpdate the server requested, not yet written.
	oweKeyUpdate bool
	// alertLen bytes of alertRec are the alert or close_notify owed to the peer. They are sealed
	// when the failure or Close happens, so keys are wiped then, not after a later Send.
	alertLen uint8
	alertRec [sizeAlertRecord]byte
}

// Reset wipes keys, instances, HandshakeBuf, the failure and any alert still owed, leaving h
// ready to Open when configured. Valid in any state.
func (h *HandlerClient) Reset() {
	h.hs.reset(&h.keys)
	buf := h.hs.recvBuf()
	clear(buf)
	h.hr.Reset(buf)
	h.err, h.alert, h.side, h.oweKeyUpdate = nil, 0, SideOK, false
	h.alertLen = 0
	clear(h.alertRec[:])
}

// Configure validates cfg and res and takes res. Valid unconfigured or ready.
func (h *HandlerClient) Configure(cfg *Config, res ConnResources) error {
	if err := h.hs.configure(cfg, res); err != nil {
		return err
	}
	h.hr.Reset(h.hs.recvBuf())
	return nil
}

// Open writes the ClientHello record into dst and starts the handshake. Valid ready.
// A dst shorter than MinSendBuffer returns [lneto.ErrShortBuffer] and changes nothing.
func (h *HandlerClient) Open(dst []byte) (n int, err error) {
	if !h.hs.ready() {
		return 0, lneto.ErrBadState
	} else if len(dst) < h.MinSendBuffer() {
		return 0, lneto.ErrShortBuffer
	}
	var e tlsraw.Encoder
	e.Reset(dst, 0)
	if alert, side := h.hs.writeHello(&e); side != SideOK {
		clear(dst)
		return 0, h.fail(alert, SideUnsent, side.error(alert, h.hs.localErr())) // Nothing reached the peer.
	}
	h.hr.Reset(h.hs.recvBuf()) // Behind the ClientHello copy until the ServerHello.
	return e.Len(), nil
}

// Recv handles the record at the start of b, decrypting it in place. It returns n, the record's
// length, which the caller discards; n == 0 with a nil error means b holds no whole record yet.
// app is application data, a view of b[:n]: the caller reads it, then clears b[:n] before
// discarding. Every other record is cleared by Recv itself. The server's close_notify returns
// io.EOF. Valid once opened.
func (h *HandlerClient) Recv(b []byte) (n int, app []byte, err error) {
	switch {
	case h.err != nil:
		return 0, nil, h.err
	case h.hs.ended() || h.hs.done() && !h.keys.in.HasKeys():
		return 0, nil, io.EOF
	case !h.hs.running() && !h.hs.done():
		return 0, nil, lneto.ErrBadState
	}
	ct, content, n, err := tlsraw.NextRecord(b)
	keyed := h.keys.in.HasKeys()
	bound := h.hs.maxRecord()
	if keyed {
		bound += recordSlack
	}
	if err == lneto.ErrInvalidLengthField || n-tlsraw.SizeHeaderRecord > bound {
		return 0, nil, h.failSend(tlsraw.AlertRecordOverflow) // Refused from the header, before waiting on the body.
	} else if err != nil {
		return 0, nil, nil // Truncated: b holds no whole record yet.
	}
	rec := b[:n]
	app, err = h.recvRecord(rec, ct, content, keyed)
	if app == nil {
		clear(rec)
	}
	return n, app, err
}

// recvRecord checks a whole record's content type for the stage h is at, RFC 8446 5, opens it
// when keyed and handles its content. app is application data, nil for any other record.
func (h *HandlerClient) recvRecord(rec []byte, ct tlsraw.ContentType, content []byte, keyed bool) (app []byte, err error) {
	switch {
	case ct == tlsraw.ContentTypeChangeCipherSpec:
		// Dropped from the ClientHello until the server Finished, outside a handshake message.
		if !h.hs.waiting() || len(content) != 1 || content[0] != 1 || h.hr.Pending() {
			return nil, h.failSend(tlsraw.AlertUnexpectedMessage)
		}
		return nil, nil
	case keyed:
		if ct != tlsraw.ContentTypeApplicationData {
			return nil, h.failSend(tlsraw.AlertUnexpectedMessage)
		}
		content, ct, err = h.keys.in.Open(rec)
		switch {
		case err == lneto.ErrInvalidField:
			return nil, h.failSend(tlsraw.AlertUnexpectedMessage) // No content type: all zeros.
		case err == lneto.ErrInvalidLengthField || err == nil && len(content) > h.hs.maxRecord():
			return nil, h.failSend(tlsraw.AlertRecordOverflow)
		case err != nil:
			return nil, h.failSend(tlsraw.AlertBadRecordMAC)
		}
	case ct != tlsraw.ContentTypeHandshake && ct != tlsraw.ContentTypeAlert:
		return nil, h.failSend(tlsraw.AlertUnexpectedMessage)
	}
	if ct != tlsraw.ContentTypeHandshake && h.hr.Pending() {
		return nil, h.failSend(tlsraw.AlertUnexpectedMessage) // RFC 8446 5.1: a message is never interleaved.
	}
	switch ct {
	case tlsraw.ContentTypeHandshake:
		if len(content) == 0 {
			return nil, h.failSend(tlsraw.AlertUnexpectedMessage) // RFC 8446 5.1.
		}
		return nil, h.recvHandshake(content)
	case tlsraw.ContentTypeAlert:
		return nil, h.recvAlert(content)
	case tlsraw.ContentTypeApplicationData:
		if !h.hs.waiting() {
			return content, nil // Zero length included, RFC 8446 5.1.
		}
	}
	return nil, h.failSend(tlsraw.AlertUnexpectedMessage) // A sealed ChangeCipherSpec among them.
}

// recvHandshake reassembles handshake content and handles every whole message: handshake ones
// until the server Finished, post-handshake ones after. A NewSessionTicket past the buffer is
// skipped.
func (h *HandlerClient) recvHandshake(content []byte) error {
	for len(content) > 0 {
		filled := h.hr.Fill(content)
		content = content[filled:]
		handled := false
		for {
			msg, err := h.hr.Next()
			if err != nil {
				if h.hs.waiting() {
					return h.fail(tlsraw.AlertInternalError, SideSent, errMessageTooLarge)
				} else if !h.hr.Skip(tlsraw.HandshakeTypeNewSessionTicket) {
					return h.failSend(tlsraw.AlertUnexpectedMessage)
				}
				handled = true
				continue
			} else if msg == nil {
				break
			}
			handled = true
			pending := h.hr.Pending() || len(content) > 0
			if !h.hs.waiting() {
				requested, alert, side := h.hs.handlePost(&h.keys, msg, pending)
				if side != SideOK {
					return h.failStep(alert, side)
				}
				h.oweKeyUpdate = h.oweKeyUpdate || requested
				continue
			} else if tlsraw.HandshakeType(msg[0]) == tlsraw.HandshakeTypeCertificate {
				msg = h.hr.Hold() // Its chain is read in place until CertificateVerify.
			}
			if alert, side := h.hs.handle(&h.keys, msg, pending); side != SideOK {
				return h.failStep(alert, side)
			} else if h.hs.keyChanged() {
				// ServerHello or server Finished, ending its record: what follows goes to a clear
				// buffer, all of HandshakeBuf.
				buf := h.hs.recvBuf()
				clear(buf)
				h.hr.Reset(buf)
			}
		}
		if filled == 0 && !handled {
			return h.fail(tlsraw.AlertInternalError, SideSent, lneto.ErrBufferFull) // HandshakeReader made no progress.
		}
	}
	return nil
}

// recvAlert handles the server's alert: a close_notify once done closes the read half and
// returns io.EOF, any other ends h without an answer, RFC 8446 6.
func (h *HandlerClient) recvAlert(content []byte) error {
	if len(content) != 2 {
		return h.failSend(tlsraw.AlertDecodeError)
	}
	desc := tlsraw.AlertDescription(content[1])
	if desc == tlsraw.AlertCloseNotify && h.hs.done() {
		h.hs.closeRead(&h.keys)
		h.release()
		return io.EOF
	}
	return h.fail(desc, SideReceived, desc)
}

// Send writes the next record h owes the peer into dst: a failure's alert or close_notify, the
// client's last flight once the server's Finished is verified, or a KeyUpdate the server
// requested. Call until it returns 0. Once failed, every call also returns the failure.
func (h *HandlerClient) Send(dst []byte) (n int, err error) {
	switch {
	case h.alertLen > 0:
		if len(dst) < int(h.alertLen) {
			return 0, lneto.ErrShortBuffer
		}
		n = copy(dst, h.alertRec[:h.alertLen])
		clear(h.alertRec[:])
		h.alertLen = 0
		return n, h.err
	case h.err != nil:
		return 0, h.err
	case h.hs.ended():
		return 0, nil // Closed: nothing more is owed.
	case !h.hs.running() && !h.hs.done():
		return 0, lneto.ErrBadState
	case !h.hs.wantFlight() && !(h.oweKeyUpdate && h.keys.out.HasKeys()):
		return 0, nil
	case len(dst) < h.MinSendBuffer():
		return 0, lneto.ErrShortBuffer
	}
	var e tlsraw.Encoder
	e.Reset(dst, 0)
	var alert tlsraw.AlertDescription
	var side AlertSide
	if h.hs.wantFlight() {
		alert, side = h.hs.writeFlight(&h.keys, &e)
	} else {
		alert, side = h.hs.writeKeyUpdate(&h.keys, &e)
		h.oweKeyUpdate = false
	}
	if side != SideOK {
		clear(dst) // A failed flight may have encoded plaintext before sealing.
		return 0, h.failStep(alert, side)
	}
	return e.Len(), nil
}

// Seal seals plaintext p as application data records into dst, as much of p as fits, after a
// KeyUpdate owed or due by the AEAD limit, RFC 8446 5.5. It returns the bytes written to dst and
// of p consumed. A dst fitting no record returns [lneto.ErrShortBuffer]. Valid connected until Close,
// after which it returns [net.ErrClosed].
func (h *HandlerClient) Seal(dst, p []byte) (n, np int, err error) {
	if h.err != nil {
		return 0, 0, h.err
	} else if h.hs.ended() || h.hs.done() && !h.keys.out.HasKeys() {
		return 0, 0, net.ErrClosed // Our close_notify went out, or Close ended the handshake.
	} else if !h.hs.done() {
		return 0, 0, lneto.ErrBadState
	}
	update := h.oweKeyUpdate || h.keys.out.Seq() >= keyUpdateAfter
	overhead := tlsraw.SizeHeaderRecord + h.keys.out.Overhead()
	room := len(dst)
	if update {
		room -= sizeKeyUpdateRecord
	}
	if len(p) == 0 && !update {
		return 0, 0, nil
	} else if room < 0 || len(p) > 0 && room < overhead+1 {
		return 0, 0, lneto.ErrShortBuffer
	}
	var e tlsraw.Encoder
	e.Reset(dst, 0)
	if update {
		if alert, side := h.hs.writeKeyUpdate(&h.keys, &e); side != SideOK {
			clear(dst)
			return 0, 0, h.failStep(alert, side)
		}
		h.oweKeyUpdate = false
	}
	for np < len(p) && h.keys.out.Seq() < keyUpdateAfter {
		chunk := min(len(p)-np, tlsraw.MaxPlaintext, len(dst)-e.Len()-overhead)
		if chunk <= 0 {
			break
		}
		rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
		e.Bytes(p[np : np+chunk])
		e.SealRecord(&h.keys.out, rec, tlsraw.ContentTypeApplicationData)
		if err = e.Err(); err != nil {
			clear(dst)
			return 0, 0, h.fail(tlsraw.AlertInternalError, SideSent, err)
		}
		np += chunk
	}
	return e.Len(), np, nil
}

// Close owes the server a close_notify and wipes the write keys: Send flushes it, Recv reads on
// until the server's close_notify. Mid handshake it aborts, wiping every key. Valid once opened.
// An error is a close_notify that could not be sealed; the keys are wiped all the same.
func (h *HandlerClient) Close() (err error) {
	switch {
	case h.err != nil || h.hs.ended():
		return lneto.ErrBadState
	case h.hs.done():
		if !h.keys.out.HasKeys() {
			return lneto.ErrBadState // Already closed.
		}
		h.alertLen, err = h.sealAlert(tlsraw.AlertCloseNotify)
		h.oweKeyUpdate = false
		h.hs.closeWrite(&h.keys)
	case h.hs.running():
		h.alertLen, err = h.sealAlert(tlsraw.AlertCloseNotify)
		h.hs.end(&h.keys)
	default:
		return lneto.ErrBadState
	}
	h.release()
	return err
}

// ErrReason returns the failure that ended h, nil if none, and the alert behind it.
func (h *HandlerClient) ErrReason() (alert tlsraw.AlertDescription, side AlertSide, err error) {
	return h.alert, h.side, h.err
}

// HandshakeDone reports the handshake completed and h is neither failed nor fully closed.
func (h *HandlerClient) HandshakeDone() bool { return h.hs.done() }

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

// MinSendBuffer is the smallest dst Open and Send take: the largest of the ClientHello, the
// sealed client flight and a sealed KeyUpdate or alert. 0 before Configure.
func (h *HandlerClient) MinSendBuffer() int {
	if !h.hs.configured() {
		return 0
	}
	return max(h.hs.sendBound(), sizeKeyUpdateRecord)
}

// failSend fails h with alert as the error, owing it to the peer.
func (h *HandlerClient) failSend(alert tlsraw.AlertDescription) error {
	return h.fail(alert, SideSent, alert)
}

// failStep fails h after a handshake step failed with alert and side, its local error first.
func (h *HandlerClient) failStep(alert tlsraw.AlertDescription, side AlertSide) error {
	return h.fail(alert, side, side.error(alert, h.hs.localErr()))
}

// fail records the failure, seals the alert owed when side is SideSent with the keys left, then
// wipes every secret. A sealing failure leaves the alert unsent. It returns h's error.
func (h *HandlerClient) fail(alert tlsraw.AlertDescription, side AlertSide, err error) error {
	h.err, h.alert, h.side = err, alert, side
	if !h.hs.failed() {
		h.hs.fail()
	}
	if side == SideSent {
		if n, sealErr := h.sealAlert(alert); sealErr != nil {
			h.side = SideUnsent // A close_notify still queued stays queued.
			if _, isAlert := err.(tlsraw.AlertDescription); isAlert {
				h.err = sealErr // SideUnsent always carries a local error.
			}
		} else {
			h.alertLen = n
		}
	}
	h.hs.end(&h.keys)
	h.release()
	return h.err
}

// release wipes HandshakeBuf once h ended.
func (h *HandlerClient) release() {
	if h.hs.ended() {
		buf := h.hs.recvBuf()
		clear(buf)
		h.hr.Reset(buf)
	}
}

// sealAlert writes the alert record of desc into alertRec, sealed when keys.out is installed,
// and returns its length, 0 with the error when it cannot be sealed, as when the sequence is exhausted
// or keys.out was wiped: once keyed, never plaintext. A refused alert leaves alertRec untouched.
func (h *HandlerClient) sealAlert(desc tlsraw.AlertDescription) (uint8, error) {
	if !h.keys.out.HasKeys() && !h.hs.plainAlert() {
		return 0, lneto.ErrBadState
	}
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
		e.EndRecord(rec) // Before the ServerHello is processed: RFC 8446 5 lets the alert go plaintext.
	}
	if err := e.Err(); err != nil {
		clear(h.alertRec[:])
		return 0, err
	}
	return uint8(e.Len()), nil
}
