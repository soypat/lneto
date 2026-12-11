package tlsauto

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// errHelloRetry is a ServerHello asking for another key share. The client offers one for every
// group it holds, so none it could send would do: the cause behind handshake_failure.
var errHelloRetry = errors.New("tlsauto: HelloRetryRequest not supported")

// clientState is a clientHandshake's progress, declared in handshake order: waiting and running
// compare ranges. A failed step moves to clientFailed; a step called out of state panics.
type clientState uint8

const (
	// Zero value. configure next.
	clientUnconfigured clientState = iota // unconfigured
	// Handshake and application secrets wiped, record keys kept to seal the alert until end() called. Only reset leaves.
	clientFailed // failed
	// Ended without failure: every key and instance wiped. Only reset leaves.
	clientClosed // closed
	// Configured, instances zeroed. writeHello next.
	clientReady // ready

	// ClientHello sent: handle next. Without a CertificateRequest clientWaitCertificate is skipped.
	clientWaitServerHello         // wait ServerHello
	clientWaitEncryptedExtensions // wait EncryptedExtensions
	clientWaitCertOrRequest       // wait Certificate or CertificateRequest
	clientWaitCertificate         // wait Certificate
	clientWaitCertVerify          // wait CertificateVerify
	clientWaitFinished            // wait Finished

	// Server Finished verified. writeFlight next.
	clientWantFlight // want flight

	// Handshake wiped, record keys and application secrets kept for application data and KeyUpdate.
	// handlePost and writeKeyUpdate next; end or both closeWrite and closeRead leave.
	clientDone // done
)

// clientHandshake is the client side of the RFC 8446 handshake. It orders handshakeCommon's
// steps and handles the messages only a client sees. No I/O and no reassembly: the handler
// passes whole messages in and queues the records written to its Encoder.
type clientHandshake struct {
	common handshakeCommon // Named, not embedded: common steps are reachable only through the state machine.
	_state clientState     // access via state method. Only mutated in [clientHandshake.newState]
	// statePrev is the state before the last transition: once failed, the step that failed.
	_statePrev clientState
	// helloLen stores length of ClientHello stored in start of HandshakeBuf until ServerHello picks transcript hash.
	helloLen uint16
}

// configure validates cfg and res, takes ownership of res and zeroizes its instances.
// Valid unconfigured or ready: a handshake in any other state must be reset first.
// It also checks res fits the largest ClientHello and client flight cfg makes,
// so writeHello and writeFlight never run out of room.
func (hs *clientHandshake) configure(cfg *Config, res ConnResources) error {
	if hs.state() != clientUnconfigured && hs.state() != clientReady {
		return lneto.ErrBadState
	} else if err := checkClientBounds(cfg, &res); err != nil {
		return err
	} else if err = hs.common.configure(cfg, res, true); err != nil {
		return err
	}
	hs.newState(clientReady)
	hs.dropHello()
	return nil
}

// reset wipes record keys, every instance and the handshake, leaving a configured hs ready. Valid in any state.
func (hs *clientHandshake) reset(rk *recordKeys) {
	hs.common.reset(rk)
	hs.dropHello()
	if hs.state() != clientUnconfigured {
		hs.newState(clientReady)
	}
}

// newState moves hs to s, keeping the previous state unless s is the current one.
func (hs *clientHandshake) newState(s clientState) {
	if s != hs._state {
		hs._statePrev, hs._state = hs._state, s
	}
}

// mustState panics if client state is outside [lo..hi] inclusive range.
func (hs *clientHandshake) mustState(lo, hi clientState) {
	if hs.state() < lo || hs.state() > hi {
		panic("tlsauto: client invalid state")
	}
}

func (hs *clientHandshake) state() clientState     { return hs._state }
func (hs *clientHandshake) statePrev() clientState { return hs._statePrev }

// fail wipes the handshake and application secrets and leaves hs failed until reset.
// Record keys stay to seal the alert, localErr for the handler to read.
func (hs *clientHandshake) fail() {
	hs.common.handshakeWipe()
	hs.common.appWipe()
	hs.dropHello()
	hs.newState(clientFailed)
}

// end wipes record+application secrets and every instance. a failed hs stays failed, any other becomes closed.
// Clears local error. Valid only configured.
func (hs *clientHandshake) end(rk *recordKeys) {
	if !hs.configured() {
		panic("tlsauto: client end unconfigured")
	}
	hs.common.reset(rk)
	hs.dropHello()
	if hs.state() != clientFailed {
		hs.newState(clientClosed)
	}
}

// dropHello wipes the ClientHello copy, freeing all of HandshakeBuf for received messages.
func (hs *clientHandshake) dropHello() {
	clear(hs.common.res.HandshakeBuf[:hs.helloLen])
	hs.helloLen = 0
}

func (hs *clientHandshake) sendsSNI() bool {
	return hs.common.cfg.SendServerName != ""
}

// recvBuf is remaining part of HandshakeBuf after the cached ClientHello.
func (hs *clientHandshake) recvBuf() []byte { return hs.common.res.HandshakeBuf[hs.helloLen:] }

func (hs *clientHandshake) failed() bool { return hs.state() == clientFailed }

// ended reports hs failed or closed: only reset leaves.
func (hs *clientHandshake) ended() bool {
	return hs.state() == clientFailed || hs.state() == clientClosed
}

// keyChanges returns true if last message changed the read key (ServerHello or server finished).
func (hs *clientHandshake) keyChanged() bool {
	return hs.state() == clientWaitEncryptedExtensions || hs.state() == clientWantFlight
}

// plainAlert reports an alert may go unprotected, RFC 8446 5: hs never installed out keys,
// as before the ServerHello is handled or when that step failed.
func (hs *clientHandshake) plainAlert() bool {
	s := hs.state()
	if s == clientFailed {
		s = hs.statePrev()
	}
	return s >= clientReady && s <= clientWaitServerHello
}

func (hs *clientHandshake) wantFlight() bool { return hs.state() == clientWantFlight }
func (hs *clientHandshake) done() bool       { return hs.state() == clientDone }
func (hs *clientHandshake) configured() bool { return hs.state() != clientUnconfigured }

// ready reports writeHello is next.
func (hs *clientHandshake) ready() bool { return hs.state() == clientReady }

// waiting reports handle is next: hs waits on a server message.
func (hs *clientHandshake) waiting() bool {
	return hs.state() >= clientWaitServerHello && hs.state() <= clientWaitFinished
}

// running reports the hello is written and the handshake not over: hs waits on the server or owes its flight.
func (hs *clientHandshake) running() bool {
	return hs.state() >= clientWaitServerHello && hs.state() <= clientWantFlight
}

// maxRecord is the plaintext bound of received records.
func (hs *clientHandshake) maxRecord() int { return hs.common.cfg.maxRecord() }

// closeWrite wipes rk.out and client application secret once close_notify is sealed. Valid done.
func (hs *clientHandshake) closeWrite(rk *recordKeys) {
	hs.mustState(clientDone, clientDone)
	hs.common.closeOwn(rk)
	if !rk.in.HasKeys() {
		hs.end(rk)
	}
}

// closeRead wipes rk.in and the server's application secret after its close_notify. Valid done.
func (hs *clientHandshake) closeRead(rk *recordKeys) {
	hs.mustState(clientDone, clientDone)
	hs.common.closePeer(rk)
	if !rk.out.HasKeys() {
		hs.end(rk)
	}
}

// sendBound is the longest record hs writes: the ClientHello, or its last flight sealed with
// the largest tag. configure checked both fit a record.
func (hs *clientHandshake) sendBound() int {
	c := &hs.common
	flight, _ := clientFlightLen(&c.cfg)
	return max(tlsraw.SizeHeaderRecord+clientHelloLen(&c.cfg, &c.res), tlsraw.SizeHeaderRecord+flight+1+tlsraw.SizeAEADTag)
}

// alpnProtocol returns cfg.ALPN once negotiated, else "".
func (hs *clientHandshake) alpnProtocol() string {
	if hs.common.alpnOK {
		return hs.common.cfg.ALPN
	}
	return ""
}

// localErr returns the local error behind the last failure's alert, nil when the alert says it all.
// reset clears it: the handler takes it first.
func (hs *clientHandshake) localErr() error { return hs.common.localErr }

// alpn reports cfg.ALPN was negotiated.
func (hs *clientHandshake) alpn() bool { return hs.common.alpnOK }

// certRequested reports the server sent a CertificateRequest: only it fills a client's peerSchemes,
// with at least one scheme.
func (hs *clientHandshake) certRequested() bool { return hs.common.nPeerScheme > 0 }

// writeHello appends the ClientHello record to e: one key share per KeyExchange, all keyed now.
// Valid ready.
func (hs *clientHandshake) writeHello(e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	hs.mustState(clientReady, clientReady)
	if alert, side := hs.encodeHello(e); side != SideOK {
		hs.fail()
		return alert, side
	}
	hs.newState(clientWaitServerHello)
	return 0, SideOK
}

// handle consumes one whole handshake message, header included. pending reports more handshake
// bytes buffered behind it, which RFC 8446 5.1 forbids at the ServerHello and Finished key changes.
// Valid while waiting: the handler checks waiting first, peer input reaches here.
func (hs *clientHandshake) handle(rk *recordKeys, msg []byte, pending bool) (alert tlsraw.AlertDescription, side AlertSide) {
	if !hs.waiting() {
		panic("tlsauto: client called handle while not waiting")
	} else if len(msg) < tlsraw.SizeHeaderHandshake {
		hs.fail()
		return tlsraw.AlertDecodeError, SideSent // The handler passes whole messages; refuse rather than index past.
	}
	typ := tlsraw.HandshakeType(msg[0])
	var next clientState
	switch hs.state() {
	case clientWaitServerHello:
		if alert, side = expect(typ, tlsraw.HandshakeTypeServerHello, pending); side == SideOK {
			alert, side = hs.readServerHello(rk, msg)
		}
		next = clientWaitEncryptedExtensions
	case clientWaitEncryptedExtensions:
		if alert, side = expect(typ, tlsraw.HandshakeTypeEncryptedExtensions, false); side == SideOK {
			alert, side = hs.readEncryptedExtensions(msg)
		}
		next = clientWaitCertOrRequest
	case clientWaitCertOrRequest:
		if typ == tlsraw.HandshakeTypeCertificateRequest {
			alert, side = hs.readCertificateRequest(msg)
			next = clientWaitCertificate
			break
		}
		fallthrough
	case clientWaitCertificate:
		if alert, side = expect(typ, tlsraw.HandshakeTypeCertificate, false); side == SideOK {
			alert, side = hs.common.certificateSet(msg)
		}
		next = clientWaitCertVerify
	case clientWaitCertVerify:
		if alert, side = expect(typ, tlsraw.HandshakeTypeCertificateVerify, false); side == SideOK {
			alert, side = hs.common.certificateVerify(msg)
		}
		next = clientWaitFinished
	case clientWaitFinished:
		if alert, side = expect(typ, tlsraw.HandshakeTypeFinished, pending); side == SideOK {
			alert, side = hs.readServerFinished(rk, msg)
		}
		next = clientWantFlight
	}
	if side != SideOK {
		hs.fail()
		return alert, side
	}
	hs.newState(next)
	return 0, SideOK
}

// writeFlight appends Certificate, CertificateVerify (when asked to authenticate) and Finished
// in one record sealed with the client handshake key, then installs the client application key
// and wipes the handshake. Valid once the server Finished is verified.
func (hs *clientHandshake) writeFlight(rk *recordKeys, e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	hs.mustState(clientWantFlight, clientWantFlight)
	c := &hs.common
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	if hs.certRequested() {
		// RFC 8446 4.4.2: without a usable credential the client sends an empty Certificate.
		scheme := c.ownScheme()
		if alert, side := c.writeCertificate(e, nil, scheme != 0); side != SideOK {
			hs.fail()
			return alert, side
		} else if scheme != 0 {
			if alert, side = c.writeCertificateVerify(e, scheme); side != SideOK {
				hs.fail()
				return alert, side
			}
		}
	}
	c.writeFinished(e)
	e.SealRecord(&rk.out, rec, tlsraw.ContentTypeHandshake)
	if alert, side := c.encoded(e); side != SideOK {
		hs.fail()
		return alert, side
	} else if alert, side = c.appInstallOwn(rk); side != SideOK { // Only once the flight is sealed with the handshake key.
		hs.fail()
		return alert, side
	}
	c.handshakeWipe()
	hs.newState(clientDone)
	return 0, SideOK
}

// encodeHello writes the ClientHello record and keeps a copy of the message at start of HandshakeBuf.
// Extensions are written in the order clientHelloLen counts them.
func (hs *clientHandshake) encodeHello(e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	rec := e.StartRecord(tlsraw.ContentTypeHandshake)
	msg := e.StartMessage(tlsraw.HandshakeTypeClientHello)
	e.Uint16(tlsraw.VersionTLS12)
	random := e.Reserve(tlsraw.SizeHelloRandom)
	if random == nil {
		return c.encoded(e)
	} else if _, err := c.rd.Read(random); err != nil {
		return c.fault(err, tlsraw.AlertInternalError)
	}
	e.Uint8(0) // Empty legacy_session_id: no middlebox compatibility mode.
	list := e.Open(2)
	for i := range c.res.Suites {
		e.Uint16(c.res.Suites[i].ID)
	}
	e.Close(list, 2)
	e.Uint8(1) // legacy_compression_methods: null only.
	e.Uint8(0)
	exts := e.Open(2)
	e.SupportedVersions(false)
	var groups [maxKeyExchanges]uint16
	for i := range c.res.KeyExchanges {
		groups[i] = c.res.KeyExchanges[i].ID
	}
	e.SupportedGroups(groups[:len(c.res.KeyExchanges)])
	e.SignatureAlgorithms(c.cfg.Schemes)
	ext := e.StartExtension(tlsraw.ExtKeyShare)
	list = e.Open(2)
	for i := range c.res.KeyExchanges {
		g := &c.res.KeyExchanges[i]
		share := e.KeyShareEntry(g.ID, g.ClientShareLen)
		if share == nil {
			return c.encoded(e)
		}
		n, err := g.Exchanger.ClientGenerateRekey(share, &c.rd)
		if err == nil && n != g.ClientShareLen {
			err = lneto.ErrInvalidConfig // Exchanger disagrees with its KeyExchange.
		}
		if err != nil {
			return c.fault(err, tlsraw.AlertInternalError)
		}
	}
	e.Close(list, 2)
	e.EndExtension(ext)
	if hs.sendsSNI() {
		e.ServerName(c.cfg.SendServerName)
	}
	if c.cfg.ALPN != "" {
		e.ALPN(c.cfg.ALPN)
	}
	e.Close(exts, 2)
	hello := e.EndMessage(msg)
	e.EndRecord(rec)
	if alert, side := c.encoded(e); side != SideOK {
		return alert, side
	}
	if len(hello) > len(c.res.HandshakeBuf) {
		// configure checked this; refuse rather than keep a partial transcript.
		return c.fault(lneto.ErrInvalidConfig, tlsraw.AlertInternalError)
	}
	hs.helloLen = uint16(copy(c.res.HandshakeBuf, hello))
	return 0, SideOK
}

// handlePost consumes one whole server message after its Finished, RFC 8446 4.6: NewSessionTicket is
// ignored, KeyUpdate rekeys rk.in; pending as in handle. updateRequested owes the server one writeKeyUpdate
// before the next application data, 4.6.3: after writeFlight, one for any number of requests, none after closeWrite.
// Valid while wanting the flight or done, before closeRead.
func (hs *clientHandshake) handlePost(rk *recordKeys, msg []byte, pending bool) (updateRequested bool, alert tlsraw.AlertDescription, side AlertSide) {
	hs.mustState(clientWantFlight, clientDone)
	if !rk.in.HasKeys() {
		panic("tlsauto: client handlePost after closeRead") // prevent publicly derivable key install.
	} else if len(msg) < tlsraw.SizeHeaderHandshake {
		alert, side = tlsraw.AlertDecodeError, SideSent // The handler passes whole messages; refuse rather than index past.
	} else if typ := tlsraw.HandshakeType(msg[0]); typ == tlsraw.HandshakeTypeNewSessionTicket {
		return false, 0, SideOK // Never resumed from, so never parsed.
	} else if alert, side = expect(typ, tlsraw.HandshakeTypeKeyUpdate, pending); side == SideOK {
		updateRequested, alert, side = hs.common.readKeyUpdate(rk, msg) // Post-handshake authentication is never offered.
	}
	if side != SideOK {
		hs.fail()
	}
	return updateRequested, alert, side
}

// writeKeyUpdate appends a KeyUpdate record not requesting the server's, sealed with the current
// rk.out, then updates the client's application secret and rk.out, RFC 8446 4.6.3. Valid done.
func (hs *clientHandshake) writeKeyUpdate(rk *recordKeys, e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	hs.mustState(clientDone, clientDone)
	if !rk.out.HasKeys() {
		panic("tlsauto: client writeKeyUpdate after closeWrite")
	}
	c := &hs.common
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	msg := e.StartMessage(tlsraw.HandshakeTypeKeyUpdate)
	e.Uint8(0) // update_not_requested.
	e.EndMessage(msg)
	e.SealRecord(&rk.out, rec, tlsraw.ContentTypeHandshake)
	alert, side := c.encoded(e)
	if side == SideOK {
		alert, side = c.appUpdateOwn(rk)
	}
	if side != SideOK {
		hs.fail()
	}
	return alert, side
}

// readServerHello checks the ServerHello selects TLS 1.3 with a suite and group this client
// offered, RFC 8446 4.1.3, and installs the handshake traffic keys of both directions.
// The version is decided first: an older hello is protocol_version, whatever else it holds.
// The ClientHello copy goes to the transcript first and is wiped after.
func (hs *clientHandshake) readServerHello(rk *recordKeys, msg []byte) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	body := msg[tlsraw.SizeHeaderHandshake:]
	var sh tlsraw.HelloServerMsg
	if n, err := sh.Decode(body); err != nil || n != len(body) {
		return tlsraw.AlertDecodeError, SideSent
	} else if binary.BigEndian.Uint16(body) != tlsraw.VersionTLS12 {
		return tlsraw.AlertProtocolVersion, SideSent // legacy_version.
	}
	var version uint16
	var seen extSeen
	var vld lneto.Validator
	for exts := sh.Extensions(); len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return tlsraw.AlertDecodeError, SideSent
		}
		exts = exts[len(ef.RawData()):]
		if alert, side := checkExt(ef, &vld, true, &seen); side != SideOK {
			return alert, side
		} else if ef.Type() == tlsraw.ExtSupportedVersions {
			version = binary.BigEndian.Uint16(ef.Data())
		}
	}
	if version == 0 {
		return tlsraw.AlertProtocolVersion, SideSent // RFC 8446 D.1: a TLS 1.2 or older ServerHello.
	} else if version != tlsraw.VersionTLS13 {
		return tlsraw.AlertIllegalParameter, SideSent // RFC 8446 4.2.1: a version not offered.
	} else if *sh.Random() == helloRetryRandom {
		return c.fault(errHelloRetry, tlsraw.AlertHandshakeFailure)
	} else if len(sh.SessionID()) != 0 || sh.Compression() != 0 {
		return tlsraw.AlertIllegalParameter, SideSent // Echo of an empty legacy_session_id; null compression.
	}
	var group uint16
	var share []byte
	for exts := sh.Extensions(); len(exts) > 0; { // Frames checked above.
		ef, _ := tlsraw.NewExtensionFrame(exts)
		exts = exts[len(ef.RawData()):]
		switch ef.Type() {
		case tlsraw.ExtSupportedVersions:
		case tlsraw.ExtKeyShare:
			g, key, _, err := tlsraw.NextKeyShare(ef.Data(), true)
			if err != nil || key == nil {
				return tlsraw.AlertIllegalParameter, SideSent // Only a HelloRetryRequest names a group without a share.
			}
			group, share = uint16(g), key
		default:
			return tlsraw.AlertUnsupportedExtension, SideSent // RFC 8446 4.2: no other extension was offered for a ServerHello.
		}
	}
	if share == nil {
		return tlsraw.AlertMissingExtension, SideSent
	}
	if alert, side := c.useSuite(uint16(sh.CipherSuite())); side != SideOK {
		return alert, side
	} else if alert, side = c.clientShared(group, share); side != SideOK {
		return alert, side
	}
	alert, side := c.handshakeKeys(rk, hs.common.res.HandshakeBuf[:hs.helloLen], msg)
	hs.dropHello()
	return alert, side
}

// readEncryptedExtensions checks the server answers only what this client offered, RFC 8446 4.2:
// server_name acknowledged empty, the one ALPN protocol offered, and supported_groups, the
// server's preference. An offered extension that is never answered here is illegal_parameter.
func (hs *clientHandshake) readEncryptedExtensions(msg []byte) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	body := msg[tlsraw.SizeHeaderHandshake:]
	if len(body) < 2 || int(binary.BigEndian.Uint16(body)) != len(body)-2 {
		return tlsraw.AlertDecodeError, SideSent
	}
	var seen extSeen
	var vld lneto.Validator
	for exts := body[2:]; len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return tlsraw.AlertDecodeError, SideSent
		}
		exts = exts[len(ef.RawData()):]
		if alert, side := checkExt(ef, &vld, true, &seen); side != SideOK {
			return alert, side // Shape checked too: a server_name acknowledgement is empty, an ALPN names one protocol.
		}
		switch ef.Type() {
		case tlsraw.ExtServerName:
			if c.cfg.SendServerName == "" {
				return tlsraw.AlertUnsupportedExtension, SideSent
			}
		case tlsraw.ExtALPN:
			if c.cfg.ALPN == "" {
				return tlsraw.AlertUnsupportedExtension, SideSent
			} else if string(ef.Data()[3:]) != c.cfg.ALPN {
				return tlsraw.AlertIllegalParameter, SideSent // RFC 7301 3.2: one of the protocols offered.
			}
			c.alpnOK = true
		case tlsraw.ExtSupportedGroups:
			// RFC 8446 4.2.7: the server's preference, informational only.
		case tlsraw.ExtSupportedVersions, tlsraw.ExtKeyShare, tlsraw.ExtSignatureAlgorithms:
			return tlsraw.AlertIllegalParameter, SideSent
		default:
			return tlsraw.AlertUnsupportedExtension, SideSent
		}
	}
	if c.cfg.ALPN != "" && !c.alpnOK {
		return tlsraw.AlertNoApplicationProtocol, SideSent // Config.ALPN is the one protocol the client speaks.
	}
	c.addMessage(msg)
	return 0, SideOK
}

// readCertificateRequest keeps the schemes the server accepts in the client's CertificateVerify,
// RFC 8446 4.3.2. Its context must be empty: post-handshake authentication is never offered.
// Extensions a CertificateRequest may carry are ignored, those of other messages are illegal_parameter.
func (hs *clientHandshake) readCertificateRequest(msg []byte) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	body := msg[tlsraw.SizeHeaderHandshake:]
	if len(body) < 1+2 {
		return tlsraw.AlertDecodeError, SideSent
	} else if body[0] != 0 {
		return tlsraw.AlertIllegalParameter, SideSent
	} else if int(binary.BigEndian.Uint16(body[1:])) != len(body)-3 {
		return tlsraw.AlertDecodeError, SideSent
	}
	var seen extSeen
	var vld lneto.Validator
	for exts := body[3:]; len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return tlsraw.AlertDecodeError, SideSent
		}
		exts = exts[len(ef.RawData()):]
		if alert, side := checkExt(ef, &vld, true, &seen); side != SideOK {
			return alert, side
		}
		switch ef.Type() {
		case tlsraw.ExtSignatureAlgorithms:
			if alert, side := c.readSignatureAlgorithms(ef.Data()); side != SideOK {
				return alert, side
			}
		case tlsraw.ExtSupportedVersions, tlsraw.ExtKeyShare, tlsraw.ExtSupportedGroups, tlsraw.ExtServerName, tlsraw.ExtALPN:
			return tlsraw.AlertIllegalParameter, SideSent
		}
	}
	if !seen.has(tlsraw.ExtSignatureAlgorithms) {
		return tlsraw.AlertMissingExtension, SideSent
	}
	c.addMessage(msg)
	return 0, SideOK
}

// readServerFinished checks the server Finished, then derives the application secrets from the
// transcript it ends and installs the server's: the server may send application data next.
func (hs *clientHandshake) readServerFinished(rk *recordKeys, msg []byte) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	if alert, side := c.readFinished(msg); side != SideOK {
		return alert, side
	}
	c.deriveMaster()
	return c.appInstallPeer(rk)
}

// checkClientBounds checks the ClientHello cfg and res make fits one record and, with the largest
// ServerHello behind it, HandshakeBuf, and the largest client flight fits one record.
func checkClientBounds(cfg *Config, res *ConnResources) error {
	hello := clientHelloLen(cfg, res)
	flight, err := clientFlightLen(cfg)
	if err != nil {
		return err
	} else if hello > tlsraw.MaxPlaintext || hello+serverHelloLen(res) > len(res.HandshakeBuf) || flight > tlsraw.MaxPlaintext {
		return lneto.ErrInvalidConfig
	}
	return nil
}

// serverHelloLen is the length of the largest ServerHello message accepted for res: an empty
// legacy_session_id echo, supported_versions and the largest server key share.
func serverHelloLen(res *ConnResources) int {
	share := 0
	for i := range res.KeyExchanges {
		share = max(share, res.KeyExchanges[i].ServerShareLen)
	}
	// Header, legacy_version, random, legacy_session_id_echo, cipher_suite, legacy_compression_method, extensions length.
	n := tlsraw.SizeHeaderHandshake + 2 + tlsraw.SizeHelloRandom + 1 + 2 + 1 + 2
	n += 4 + 2             // supported_versions.
	n += 4 + 2 + 2 + share // key_share.
	return n
}

// clientHelloLen is the exact length of the ClientHello message writeHello encodes for cfg and res.
func clientHelloLen(cfg *Config, res *ConnResources) int {
	// Header, legacy_version, random, legacy_session_id, cipher_suites, legacy_compression_methods, extensions length.
	n := tlsraw.SizeHeaderHandshake + 2 + tlsraw.SizeHelloRandom + 1 + 2 + 2*len(res.Suites) + 2 + 2
	n += 4 + 1 + 2                       // supported_versions.
	n += 4 + 2 + 2*len(res.KeyExchanges) // supported_groups.
	n += 4 + 2 + 2*len(cfg.Schemes)      // signature_algorithms.
	n += 4 + 2                           // key_share.
	for i := range res.KeyExchanges {
		n += 2 + 2 + res.KeyExchanges[i].ClientShareLen
	}
	if cfg.SendServerName != "" {
		n += 4 + 2 + 1 + 2 + len(cfg.SendServerName)
	}
	if cfg.ALPN != "" {
		n += 4 + 2 + 1 + len(cfg.ALPN)
	}
	return n
}

// clientFlightLen bounds the plaintext of the client's last flight: Certificate with cfg's
// chain, a CertificateVerify of up to maxSignatureLen when it has a credential, and Finished.
func clientFlightLen(cfg *Config) (int, error) {
	n := tlsraw.SizeHeaderHandshake + 1 + 3 // Certificate with an empty context and list.
	if cred := cfg.Credential; cred != nil {
		for i := range cred.NumCerts() {
			certLen, err := cred.Cert(nil, i) // CertChain reports the length it needs.
			if err != nil && err != io.ErrShortBuffer {
				return 0, err
			}
			n += 3 + certLen + 2
		}
		n += tlsraw.SizeHeaderHandshake + 2 + 2 + maxSignatureLen
	}
	return n + tlsraw.SizeHeaderHandshake + maxHashSize, nil
}

// expect rejects a message of the wrong type, or one with handshake bytes pending behind it
// at a key change, RFC 8446 5.1.
func expect(got, want tlsraw.HandshakeType, pendingAtKeyChange bool) (tlsraw.AlertDescription, AlertSide) {
	if got != want || pendingAtKeyChange {
		return tlsraw.AlertUnexpectedMessage, SideSent
	}
	return 0, SideOK
}
