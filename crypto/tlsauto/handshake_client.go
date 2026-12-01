package tlsauto

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// errHelloRetry is a ServerHello asking for another key share. The client offers one for every
// group it holds, so none it could send would do: the cause behind handshake_failure.
var errHelloRetry = errors.New("tlsauto: HelloRetryRequest not supported")

// hsState is a clientHandshake's place in its lifecycle. Each method is valid in the states
// its doc names. In any other configure returns [lneto.ErrBadState]; the rest return
// internal_error caused by it. Neither changes the state. writeHello, handle and writeFlight
// clear localErr on entry: it reports only on the last of them.
type hsState uint8

const (
	hsUnconfigured hsState = iota // Zero value. Only configure.
	hsZeroed                      // Configured, no instance keyed. configure or writeHello.
	hsWaitServerHello
	hsWaitEncryptedExtensions
	hsWaitCertOrRequest
	hsWaitCertificate // After CertificateRequest.
	hsWaitCertVerify
	hsWaitFinished
	hsWantFlight // Server Finished verified: writeFlight next.
	hsDone       // Handshake wiped, record keys live. Only reset.
	hsFailed     // Handshake wiped, record keys kept to seal the alert. Only reset.
)

// clientHandshake is the client side of the RFC 8446 handshake. It orders handshakeCommon's
// steps and handles the messages only a client sees. No I/O and no reassembly: the handler
// passes whole messages in and queues the records written to its Encoder.
type clientHandshake struct {
	common handshakeCommon // Named, not embedded: common steps are reachable only through the state machine.
	state  hsState
	// helloLen is the length of the ClientHello copied to the start of common.res.certBuf()
	// until ServerHello picks the transcript hash. The server Certificate later overwrites it.
	helloLen uint16
}

// configure validates cfg and res, takes ownership of res and zeroizes its instances.
// Valid unconfigured or zeroed: a handshake in any other state must be reset first.
// It also checks res fits the largest ClientHello and client flight cfg makes,
// so writeHello and writeFlight never run out of room.
func (hs *clientHandshake) configure(cfg *Config, res ConnResources) error {
	if hs.state != hsUnconfigured && hs.state != hsZeroed {
		return lneto.ErrBadState
	} else if err := checkClientBounds(cfg, &res); err != nil {
		return err
	} else if err = hs.common.configure(cfg, res, true); err != nil {
		return err
	}
	hs.state = hsZeroed
	hs.helloLen = 0
	return nil
}

// reset wipes record keys, every instance and the handshake, leaving hs zeroed. Valid in any state.
func (hs *clientHandshake) reset(rk *recordKeys) {
	hs.common.reset(rk)
	hs.helloLen = 0
	if hs.state != hsUnconfigured {
		hs.state = hsZeroed
	}
}

// writeHello appends the ClientHello record to e: one key share per KeyExchange, all keyed now.
// Valid zeroed.
func (hs *clientHandshake) writeHello(e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	hs.common.clearLocalErr()
	if hs.state != hsZeroed {
		return hs.common.fault(lneto.ErrBadState, tlsraw.AlertInternalError)
	} else if alert, side := hs.encodeHello(e); side != SideOK {
		return hs.fail(alert, side)
	}
	hs.state = hsWaitServerHello
	return 0, SideOK
}

// handle consumes one whole handshake message, header included. pending reports more handshake
// bytes buffered behind it, which RFC 8446 5.1 forbids at the ServerHello and Finished key changes.
// Valid while waiting on the server.
func (hs *clientHandshake) handle(rk *recordKeys, msg []byte, pending bool) (tlsraw.AlertDescription, AlertSide) {
	hs.common.clearLocalErr()
	if hs.state < hsWaitServerHello || hs.state > hsWaitFinished {
		return hs.common.fault(lneto.ErrBadState, tlsraw.AlertInternalError)
	} else if len(msg) < tlsraw.SizeHeaderHandshake {
		return hs.fail(tlsraw.AlertDecodeError, SideSent) // The handler passes whole messages; refuse rather than index past.
	}
	typ := tlsraw.HandshakeType(msg[0])
	var next hsState
	var alert tlsraw.AlertDescription
	var side AlertSide
	switch hs.state {
	case hsWaitServerHello:
		if alert, side = expect(typ, tlsraw.HandshakeTypeServerHello, pending); side == SideOK {
			alert, side = hs.readServerHello(rk, msg)
		}
		next = hsWaitEncryptedExtensions
	case hsWaitEncryptedExtensions:
		if alert, side = expect(typ, tlsraw.HandshakeTypeEncryptedExtensions, false); side == SideOK {
			alert, side = hs.readEncryptedExtensions(msg)
		}
		next = hsWaitCertOrRequest
	case hsWaitCertOrRequest:
		if typ == tlsraw.HandshakeTypeCertificateRequest {
			alert, side = hs.readCertificateRequest(msg)
			next = hsWaitCertificate
			break
		}
		fallthrough
	case hsWaitCertificate:
		if alert, side = expect(typ, tlsraw.HandshakeTypeCertificate, false); side == SideOK {
			alert, side = hs.common.readCertificate(msg)
		}
		next = hsWaitCertVerify
	case hsWaitCertVerify:
		if alert, side = expect(typ, tlsraw.HandshakeTypeCertificateVerify, false); side == SideOK {
			alert, side = hs.common.readCertificateVerify(msg)
		}
		next = hsWaitFinished
	case hsWaitFinished:
		if alert, side = expect(typ, tlsraw.HandshakeTypeFinished, pending); side == SideOK {
			alert, side = hs.readServerFinished(rk, msg)
		}
		next = hsWantFlight
	}
	if side != SideOK {
		return hs.fail(alert, side)
	}
	hs.state = next
	return 0, SideOK
}

// writeFlight appends Certificate, CertificateVerify (when asked to authenticate) and Finished
// in one record sealed with the client handshake key, then installs the client application key
// and wipes the handshake. Valid once the server Finished is verified.
func (hs *clientHandshake) writeFlight(rk *recordKeys, e *tlsraw.Encoder) (tlsraw.AlertDescription, AlertSide) {
	hs.common.clearLocalErr()
	if hs.state != hsWantFlight {
		return hs.common.fault(lneto.ErrBadState, tlsraw.AlertInternalError)
	}
	c := &hs.common
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	if hs.certRequested() {
		// RFC 8446 4.4.2: without a usable credential the client sends an empty Certificate.
		scheme := c.ownScheme()
		if alert, side := c.writeCertificate(e, nil, scheme != 0); side != SideOK {
			return hs.fail(alert, side)
		} else if scheme != 0 {
			if alert, side = c.writeCertificateVerify(e, scheme); side != SideOK {
				return hs.fail(alert, side)
			}
		}
	}
	c.writeFinished(e)
	e.SealRecord(&rk.out, rec, tlsraw.ContentTypeHandshake)
	if alert, side := c.encoded(e); side != SideOK {
		return hs.fail(alert, side)
	} else if alert, side = c.installOwnApp(rk); side != SideOK { // Only once the flight is sealed with the handshake key.
		return hs.fail(alert, side)
	}
	c.wipeHandshake()
	hs.state = hsDone
	return 0, SideOK
}

func (hs *clientHandshake) wantFlight() bool { return hs.state == hsWantFlight }
func (hs *clientHandshake) done() bool       { return hs.state == hsDone }
func (hs *clientHandshake) configured() bool { return hs.state != hsUnconfigured }

// ready reports hs is configured and zeroed: writeHello is next.
func (hs *clientHandshake) ready() bool { return hs.state == hsZeroed }

// running reports the hello is written and the handshake not over: hs waits on the server or owes its flight.
func (hs *clientHandshake) running() bool {
	return hs.state >= hsWaitServerHello && hs.state <= hsWantFlight
}

// reassemblyBuf is the half of HandshakeBuf the record layer reassembles messages in.
func (hs *clientHandshake) reassemblyBuf() []byte { return hs.common.res.reassemblyBuf() }

// maxRecord is the plaintext bound of received records.
func (hs *clientHandshake) maxRecord() int { return hs.common.cfg.maxRecord() }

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
func (hs *clientHandshake) localErr() error { return hs.common.localErr() }

// alpn reports cfg.ALPN was negotiated.
func (hs *clientHandshake) alpn() bool { return hs.common.alpnOK }

// certRequested reports the server sent a CertificateRequest: only it fills a client's peerSchemes,
// with at least one scheme.
func (hs *clientHandshake) certRequested() bool { return hs.common.nPeerScheme > 0 }

// encodeHello writes the ClientHello record and keeps a copy of the message in certBuf.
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
	if sendsSNI(&c.cfg) {
		e.ServerName(c.cfg.ServerName)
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
	certBuf := c.res.certBuf()
	if len(hello) > len(certBuf) {
		// configure checked this; refuse rather than keep a partial transcript.
		return c.fault(lneto.ErrInvalidConfig, tlsraw.AlertInternalError)
	}
	hs.helloLen = uint16(copy(certBuf, hello))
	return 0, SideOK
}

// readServerHello checks the ServerHello selects TLS 1.3 with a suite and group this client
// offered, RFC 8446 4.1.3, and installs the handshake traffic keys of both directions.
// The ClientHello copy in certBuf goes to the transcript first; certBuf is free after.
func (hs *clientHandshake) readServerHello(rk *recordKeys, msg []byte) (tlsraw.AlertDescription, AlertSide) {
	c := &hs.common
	body := msg[tlsraw.SizeHeaderHandshake:]
	var sh tlsraw.HelloServerMsg
	if n, err := sh.Decode(body); err != nil || n != len(body) {
		return tlsraw.AlertDecodeError, SideSent
	} else if binary.BigEndian.Uint16(body) != tlsraw.VersionTLS12 {
		return tlsraw.AlertProtocolVersion, SideSent // legacy_version.
	} else if *sh.Random() == helloRetryRandom {
		return c.fault(errHelloRetry, tlsraw.AlertHandshakeFailure)
	} else if len(sh.SessionID()) != 0 || sh.Compression() != 0 {
		return tlsraw.AlertIllegalParameter, SideSent // Echo of an empty legacy_session_id; null compression.
	}
	var version, group uint16
	var share []byte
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
		}
		switch ef.Type() {
		case tlsraw.ExtSupportedVersions:
			version = binary.BigEndian.Uint16(ef.Data())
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
	if version == 0 {
		return tlsraw.AlertProtocolVersion, SideSent // A TLS 1.2 or older ServerHello.
	} else if version != tlsraw.VersionTLS13 {
		return tlsraw.AlertIllegalParameter, SideSent // RFC 8446 4.2.1: a version not offered.
	} else if share == nil {
		return tlsraw.AlertMissingExtension, SideSent
	}
	if alert, side := c.useSuite(uint16(sh.CipherSuite())); side != SideOK {
		return alert, side
	} else if alert, side = c.clientShared(group, share); side != SideOK {
		return alert, side
	}
	alert, side := c.handshakeKeys(rk, c.res.certBuf()[:hs.helloLen], msg)
	hs.helloLen = 0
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
			if !sendsSNI(&c.cfg) {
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
	return c.installPeerApp(rk)
}

// fail wipes the handshake and leaves hs failed until reset, returning alert and side as given.
// Record keys stay to seal the alert. side must be a failure's: SideOK panics.
func (hs *clientHandshake) fail(alert tlsraw.AlertDescription, side AlertSide) (tlsraw.AlertDescription, AlertSide) {
	if side == SideOK {
		panic("tlsauto: handshake failed with SideOK")
	}
	hs.common.wipeHandshake()
	hs.helloLen = 0
	hs.state = hsFailed
	return alert, side
}

// checkClientBounds checks the ClientHello cfg and res make fits one record and certBuf, where it
// is kept for the transcript, and the largest client flight fits one record.
func checkClientBounds(cfg *Config, res *ConnResources) error {
	hello := clientHelloLen(cfg, res)
	flight, err := clientFlightLen(cfg)
	if err != nil {
		return err
	} else if hello > tlsraw.MaxPlaintext || hello > len(res.certBuf()) || flight > tlsraw.MaxPlaintext {
		return lneto.ErrInvalidConfig
	}
	return nil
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
	if sendsSNI(cfg) {
		n += 4 + 2 + 1 + 2 + len(cfg.ServerName)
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

// sendsSNI reports whether the ClientHello names cfg.ServerName: RFC 6066 3 allows no IP literal.
func sendsSNI(cfg *Config) bool {
	if cfg.ServerName == "" {
		return false
	}
	_, err := netip.ParseAddr(cfg.ServerName)
	return err != nil
}
