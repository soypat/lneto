package tlsauto

import (
	"bytes"
	"cmp"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/rfc8448"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
)

// errStillWaiting is a handshake the server stopped answering: the client never owes its flight.
var errStillWaiting = errors.New("test: client still waiting on the server")

func errReason(client *HandlerClient) string {
	alert, side, err := client.ErrReason()
	return fmt.Sprintf("ErrReason %v %v %v", alert, side, err)
}

type clientTest struct {
	name         string
	client       func(cfg *Config, res *ConnResources) // Changes the client's valid baseline; nil keeps it.
	server       func(cfg *Config)                     // Changes the server's Config; nil keeps it.
	suite, group uint16                                // Server's pick; 0 for the client's first offer.
	saySuite     uint16                                // Suite the ServerHello claims; 0 tells the truth.
	sayGroup     uint16                                // Group of the ServerHello key share; 0 tells the truth.
	hrr          bool                                  // ServerHello carries the HelloRetryRequest random.
	sid          []byte                                // legacy_session_id_echo of the ServerHello; nil echoes the client's empty one.
	alpn         string                                // Protocol the server selects in EncryptedExtensions; "" for none.
	certReq      bool                                  // Server sends a CertificateRequest.
	crCtx        []byte                                // certificate_request_context of the CertificateRequest.
	drop         []tlsraw.ExtensionType                // Extensions the server leaves out; each lives in one server message.
	extraIn      tlsraw.HandshakeType                  // Message the server appends extra to.
	extra        []byte                                // Encoded extensions appended to extraIn's extensions.
	skip         tlsraw.HandshakeType                  // Message the server never sends.
	pending      tlsraw.HandshakeType                  // Message handed to the client with handshake bytes pending behind it.
	tamper       tlsraw.HandshakeType                  // Message the server flips one byte of, after adding it to its transcript.
	tamperAt     int                                   // Body offset of the flipped byte, from the end when negative.
	post         []byte                                // Messages the server seals in one record after its Finished; nil for a KeyUpdate requesting the client's.
	postEarly    bool                                  // post reaches the client before its flight, while it owes it.
	wantErr      error                                 // First error of the client, nil for a handshake it completes.
	wantAlert    tlsraw.AlertDescription               // Alert a failed client sends when wantErr is not an alert itself.
}

// TestClientHandshake runs a client against a server made of handshakeCommon's server side and
// test glue that answers the client's real flights. Each row breaks one thing a server sends.
func TestClientHandshake(t *testing.T) {
	tests, scfg := clientTests(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(&scfg); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
		})
	}
}

// clientTests are TestClientHandshake's rows and the server Config they run against.
func clientTests(t *testing.T) ([]clientTest, Config) {
	const (
		sh   = tlsraw.HandshakeTypeServerHello
		ee   = tlsraw.HandshakeTypeEncryptedExtensions
		cr   = tlsraw.HandshakeTypeCertificateRequest
		cert = tlsraw.HandshakeTypeCertificate
		cv   = tlsraw.HandshakeTypeCertificateVerify
		fin  = tlsraw.HandshakeTypeFinished
		nst  = tlsraw.HandshakeTypeNewSessionTicket
		ku   = tlsraw.HandshakeTypeKeyUpdate
	)
	ticket := rawMsg(nst, make([]byte, 20)...) // Contents are never read.
	scred, ccred := newTestCred(t, 's'), newTestCred(t, 'c')
	hybrid := testHybrid()
	withALPN := func(cfg *Config, _ *ConnResources) { cfg.ALPN = "h2" }
	withCred := func(cfg *Config, _ *ConnResources) { cfg.Credential = ccred }
	verifier := func(alert tlsraw.AlertDescription) func(*Config, *ConnResources) {
		return func(cfg *Config, _ *ConnResources) { cfg.Verifier = alertVerifier(alert) }
	}
	// chain has the server send n copies of its leaf.
	chain := func(n int) func(*Config) {
		return func(cfg *Config) { cfg.Credential = &testCred{cert: scred.cert, key: scred.key, n: n} }
	}
	// noSNI sends no server_name. The Verifier still checks ExpectName.
	noSNI := func(cfg *Config, _ *ConnResources) { cfg.SendServerName = "" }
	share := []byte{0, 0x1d, 0, 1, 9} // A well formed server KeyShareEntry, for where none belongs.
	tests := []clientTest{
		{name: "sha256"},
		{name: "sha384", suite: suiteAES256},
		// Every length differs from X25519's: the client must use the selected group's.
		{name: "second group", group: hybrid.ID, client: func(_ *Config, res *ConnResources) {
			res.KeyExchanges = append(res.KeyExchanges, testHybrid())
		}},
		// The ServerHello is received behind the ClientHello copy kept for the transcript.
		{name: "hello and ServerHello fill HandshakeBuf", group: hybrid.ID, client: func(cfg *Config, res *ConnResources) {
			res.KeyExchanges = append(res.KeyExchanges, testHybrid())
			res.HandshakeBuf = make([]byte, clientHelloLen(cfg, res)+serverHelloLen(res))
		}},
		// ServerHello.
		{name: "suite not offered", saySuite: uint16(tlsraw.SuiteChaCha20Poly1305SHA256), wantErr: tlsraw.AlertIllegalParameter},
		{name: "suite switched", saySuite: suiteAES256, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "group not offered", sayGroup: hybrid.ID, wantErr: tlsraw.AlertIllegalParameter},
		{name: "HelloRetryRequest", hrr: true, wantErr: errHelloRetry, wantAlert: tlsraw.AlertHandshakeFailure},
		// RFC 8446 4.1.4: a real one names only the group in key_share, often with a cookie.
		{name: "HelloRetryRequest group only", hrr: true, drop: []tlsraw.ExtensionType{tlsraw.ExtKeyShare}, extraIn: sh,
			extra:   slices.Concat(rawExt(tlsraw.ExtKeyShare, 0, 0x1d), rawExt(tlsraw.ExtCookie, 0, 1, 9)),
			wantErr: errHelloRetry, wantAlert: tlsraw.AlertHandshakeFailure},
		{name: "no supported_versions", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, wantErr: tlsraw.AlertProtocolVersion},
		// RFC 8446 4.2.1: a version the client did not offer.
		{name: "TLS 1.2 selected", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, extraIn: sh, extra: rawExt(tlsraw.ExtSupportedVersions, 3, 3),
			wantErr: tlsraw.AlertIllegalParameter},
		// RFC 8446 4.1.3, D.1: without supported_versions the hello is TLS 1.2 or older, judged before anything 1.3 asks of it.
		{name: "TLS 1.2 empty extensions", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions, tlsraw.ExtKeyShare},
			wantErr: tlsraw.AlertProtocolVersion},
		{name: "TLS 1.2 extension", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, extraIn: sh,
			extra: rawExt(tlsraw.ExtRenegotiationInfo, 0), wantErr: tlsraw.AlertProtocolVersion},
		{name: "TLS 1.2 session id", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, sid: make([]byte, 32),
			wantErr: tlsraw.AlertProtocolVersion},
		{name: "session id echo", sid: make([]byte, 32), wantErr: tlsraw.AlertIllegalParameter}, // RFC 8446 4.1.3: the client sent none.
		{name: "no key_share", drop: []tlsraw.ExtensionType{tlsraw.ExtKeyShare}, wantErr: tlsraw.AlertMissingExtension},
		{name: "unoffered extension", extraIn: sh, extra: rawExt(tlsraw.ExtPreSharedKey, 0, 0), wantErr: tlsraw.AlertUnsupportedExtension},
		{name: "duplicate extension", extraIn: sh, extra: rawExt(tlsraw.ExtSupportedVersions, 3, 4), wantErr: tlsraw.AlertIllegalParameter},
		{name: "legacy_version", tamper: sh, tamperAt: 0, wantErr: tlsraw.AlertProtocolVersion},
		{name: "session id length", tamper: sh, tamperAt: 2 + tlsraw.SizeHelloRandom, wantErr: tlsraw.AlertDecodeError},
		{name: "compression", tamper: sh, tamperAt: 2 + tlsraw.SizeHelloRandom + 1 + 2, wantErr: tlsraw.AlertIllegalParameter},
		{name: "random", tamper: sh, tamperAt: 2, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "key share", tamper: sh, tamperAt: -1, wantErr: tlsraw.AlertBadRecordMAC}, // The key share ends the ServerHello.
		{name: "pending at ServerHello", pending: sh, wantErr: tlsraw.AlertUnexpectedMessage},
		// EncryptedExtensions: only answers to what the client offered, RFC 8446 4.2.
		{name: "ALPN", client: withALPN, alpn: "h2"},
		{name: "ALPN not selected", client: withALPN, wantErr: tlsraw.AlertNoApplicationProtocol},
		{name: "ALPN other protocol", client: withALPN, alpn: "http/1.1", wantErr: tlsraw.AlertIllegalParameter},
		{name: "ALPN unrequested", alpn: "h2", wantErr: tlsraw.AlertUnsupportedExtension},
		{name: "server_name not acknowledged", drop: []tlsraw.ExtensionType{tlsraw.ExtServerName}}, // RFC 6066 3: the server may ignore it.
		{name: "server_name unrequested", client: noSNI, extraIn: ee, extra: rawExt(tlsraw.ExtServerName),
			wantErr: tlsraw.AlertUnsupportedExtension},
		{name: "server_name twice", extraIn: ee, extra: rawExt(tlsraw.ExtServerName), wantErr: tlsraw.AlertIllegalParameter},
		{name: "supported_groups preference", extraIn: ee, extra: rawExt(tlsraw.ExtSupportedGroups, 0, 2, 0, 0x1d)}, // RFC 8446 4.2.7.
		{name: "key_share in EncryptedExtensions", extraIn: ee, extra: rawExt(tlsraw.ExtKeyShare, share...),
			wantErr: tlsraw.AlertIllegalParameter},
		{name: "cookie in EncryptedExtensions", extraIn: ee, extra: rawExt(tlsraw.ExtCookie, 0, 1, 9),
			wantErr: tlsraw.AlertUnsupportedExtension},
		{name: "EncryptedExtensions length", tamper: ee, tamperAt: 0, wantErr: tlsraw.AlertDecodeError},
		{name: "EncryptedExtensions skipped", skip: ee, wantErr: tlsraw.AlertUnexpectedMessage},
		// CertificateRequest.
		{name: "CertificateRequest", certReq: true, client: withCred},
		// RFC 8446 4.3.2: empty outside post-handshake authentication, which is never offered.
		{name: "CertificateRequest context", certReq: true, crCtx: []byte{1}, wantErr: tlsraw.AlertIllegalParameter},
		{name: "CertificateRequest without signature_algorithms", certReq: true, drop: []tlsraw.ExtensionType{tlsraw.ExtSignatureAlgorithms},
			wantErr: tlsraw.AlertMissingExtension},
		// RFC 8446 4.3.2: clients ignore unrecognized extensions.
		{name: "CertificateRequest unknown extension", certReq: true, client: withCred, extraIn: cr,
			extra: rawExt(tlsraw.ExtCertificateAuthorities, 0, 0)},
		{name: "key_share in CertificateRequest", certReq: true, extraIn: cr, extra: rawExt(tlsraw.ExtKeyShare, share...),
			wantErr: tlsraw.AlertIllegalParameter},
		{name: "CertificateRequest length", certReq: true, tamper: cr, tamperAt: 1, wantErr: tlsraw.AlertDecodeError},
		// Server Certificate.
		{name: "server Certificate context", tamper: cert, tamperAt: 0, wantErr: tlsraw.AlertDecodeError},
		{name: "server leaf", tamper: cert, tamperAt: -3, wantErr: errBadSig, wantAlert: tlsraw.AlertBadCertificate},
		// RFC 8446 4.2: answers to extensions the client never requests, such as OCSP status.
		{name: "CertificateEntry extension", extraIn: cert, extra: rawExt(tlsraw.ExtStatusRequest, 1, 0, 0, 0),
			wantErr: tlsraw.AlertUnsupportedExtension},
		{name: "chain at limit", server: chain(maxPeerCerts)},
		{name: "chain too long", server: chain(maxPeerCerts + 1), wantErr: errChainTooLong, wantAlert: tlsraw.AlertInternalError},
		{name: "Certificate skipped", skip: cert, wantErr: tlsraw.AlertUnexpectedMessage},
		// Server CertificateVerify.
		{name: "server scheme", tamper: cv, tamperAt: 0, wantErr: tlsraw.AlertIllegalParameter},
		{name: "server signature", tamper: cv, tamperAt: -1, wantErr: errBadSig, wantAlert: tlsraw.AlertBadCertificate},
		{name: "Verifier picks alert", client: verifier(tlsraw.AlertUnknownCA), wantErr: tlsraw.AlertUnknownCA},
		// close_notify reads as a clean end: a rejection always sends a fatal alert.
		{name: "Verifier picks close_notify", client: verifier(tlsraw.AlertCloseNotify), wantErr: tlsraw.AlertBadCertificate},
		{name: "CertificateVerify skipped", skip: cv, wantErr: tlsraw.AlertUnexpectedMessage},
		// Server Finished.
		{name: "server Finished", tamper: fin, tamperAt: -1, wantErr: tlsraw.AlertDecryptError},
		{name: "pending at Finished", pending: fin, wantErr: tlsraw.AlertUnexpectedMessage},
		{name: "Finished skipped", skip: fin, wantErr: errStillWaiting}, // The client never writes its flight.
		// Post-handshake, RFC 8446 4.6. Rows without post round-trip a requested KeyUpdate.
		{name: "KeyUpdate not requested", post: rawMsg(ku, 0)},
		{name: "KeyUpdate before client flight", post: rawMsg(ku, 1), postEarly: true}, // 4.6.3: after the server's Finished.
		{name: "NewSessionTicket", post: ticket},
		{name: "NewSessionTicket then KeyUpdate", post: slices.Concat(ticket, rawMsg(ku, 1))},
		// 4.6.1 Note: a server not requesting client authentication may send tickets with its Finished, as crypto/tls does.
		{name: "NewSessionTicket before client Finished", post: ticket, postEarly: true},
		{name: "pending at KeyUpdate", post: rawMsg(ku, 1), pending: ku, wantErr: tlsraw.AlertUnexpectedMessage}, // 5.1.
		{name: "KeyUpdate empty", post: rawMsg(ku), wantErr: tlsraw.AlertDecodeError},
		{name: "KeyUpdate long", post: rawMsg(ku, 1, 0), wantErr: tlsraw.AlertDecodeError},
		{name: "KeyUpdate value", post: rawMsg(ku, 2), wantErr: tlsraw.AlertIllegalParameter},
		// Post-handshake authentication is never offered.
		{name: "post-handshake CertificateRequest", post: rawMsg(cr, 0, 0, 0), wantErr: tlsraw.AlertUnexpectedMessage},
		// Client authentication, checked by the server.
		{name: "mutual ALPN", certReq: true, alpn: "h2", client: func(cfg *Config, res *ConnResources) {
			withCred(cfg, res)
			withALPN(cfg, res)
		}},
		{name: "mutual sha384", suite: suiteAES256, certReq: true, client: withCred},
		// RFC 8446 4.4.2.4: a server requiring client authentication answers an empty Certificate so.
		{name: "mutual without credential", certReq: true, wantErr: tlsraw.AlertCertificateRequired},
		{name: "server rejects client", certReq: true, client: withCred, wantErr: tlsraw.AlertBadCertificate,
			server: func(cfg *Config) { cfg.Verifier = alertVerifier(tlsraw.AlertBadCertificate) }},
	}
	return tests, testServerConfig(scred)
}

// run has a client from the valid baseline, changed by test.client, handshake with a server
// configured by scfg, changed by test.server, that breaks what test says. It returns the first
// error of either side or what the handshake got wrong.
func (test *clientTest) run(scfg *Config) error {
	ccfg, cres := testConfig(nil), testResources()
	if test.client != nil {
		test.client(&ccfg, &cres)
	}
	server := testServer{test: test, cfg: *scfg, res: testResources()}
	if test.server != nil {
		test.server(&server.cfg)
	}
	server.res.KeyExchanges = append(server.res.KeyExchanges, testHybrid())
	var client clientHandshake
	var crk recordKeys
	if err := client.configure(&ccfg, cres); err != nil {
		return fmt.Errorf("client configure: %w", err)
	} else if err = server.common.configure(&server.cfg, server.res, false); err != nil {
		return fmt.Errorf("server configure: %w", err)
	}
	var e tlsraw.Encoder
	out := make([]byte, tlsraw.MaxRecord) // The client's records.
	e.Reset(out, 0)
	if err := client.errReason(client.writeHello(&e)); err != nil {
		return fmt.Errorf("client hello: %w", err)
	}
	buf, flightBuf := make([]byte, 4096), make([]byte, 4096)
	const sh = tlsraw.HandshakeTypeServerHello
	serverHello, err := server.hello(out[tlsraw.SizeHeaderRecord:e.Len()], buf)
	if err != nil {
		return fmt.Errorf("server hello: %w", err)
	} else if alert, side := client.handle(&crk, test.tampered(sh, serverHello), test.pending == sh); side != SideOK {
		return test.clientFailed(&client, cres, alert, side, true)
	} else if keyed(cres) {
		return errors.New("key shares survived the ServerHello")
	} else if err = sealOpen(buf, &crk.out, &server.rk.in); err != nil {
		return err // The server's flight checks the other direction.
	}
	flight, err := server.flight(flightBuf)
	if err != nil {
		return fmt.Errorf("server flight: %w", err)
	} else if err = test.deliver(&client, cres, &crk, &server.rk, flight, buf); err != nil {
		return err
	} else if client.alpn() != (ccfg.ALPN != "") || client.certRequested() != test.certReq {
		return fmt.Errorf("client negotiated ALPN=%v certRequested=%v, want %v %v",
			client.alpn(), client.certRequested(), ccfg.ALPN != "", test.certReq)
	} else if err = server.common.asError(server.common.appInstallOwn(&server.rk)); err != nil { // Once its flight is sealed.
		return err
	} else if !client.wantFlight() {
		return errStillWaiting
	}
	var requested bool
	if test.postEarly {
		if requested, err = test.deliverPost(&client, cres, &crk, &server, buf); err != nil {
			return err
		}
	}
	e.Reset(out, 0)
	if alert, side := client.writeFlight(&crk, &e); side != SideOK {
		return test.clientFailed(&client, cres, alert, side, false)
	} else if err = server.read(out[:e.Len()]); err != nil {
		return err
	} else if !client.done() {
		return errors.New("client not done after its flight")
	} else if keyed(cres) || !internal.IsZeroed(cres.HandshakeBuf...) {
		return errors.New("handshake survived the client's flight")
	} else if err = sealOpen(buf, &crk.out, &server.rk.in); err != nil {
		return err
	}
	if !test.postEarly {
		if requested, err = test.deliverPost(&client, cres, &crk, &server, buf); err != nil {
			return err
		}
	}
	if requested {
		e.Reset(out, 0)
		if err = client.errReason(client.writeKeyUpdate(&crk, &e)); err != nil {
			return fmt.Errorf("client KeyUpdate: %w", err)
		} else if err = server.readKeyUpdate(out[:e.Len()]); err != nil {
			return err
		}
	}
	if err = sealOpen(buf, &crk.out, &server.rk.in); err != nil {
		return err
	} else if err = sealOpen(buf, &server.rk.out, &crk.in); err != nil {
		return err
	}
	// Half-close each way: the client ends once both are closed, its keys wiped.
	client.closeWrite(&crk)
	if client.ended() || crk.out.HasKeys() || !crk.in.HasKeys() {
		return errors.New("closeWrite closed more than the write half")
	}
	client.closeRead(&crk)
	if !client.ended() || client.failed() || crk.in.HasKeys() {
		return errors.New("client not closed once both halves are")
	}
	return nil
}

// deliverPost seals test.post, or a KeyUpdate requesting the client's, into one record with the
// server's application key, which it updates after each KeyUpdate. The client handles each
// message with what follows it pending. It reports whether the client owes a KeyUpdate.
func (test *clientTest) deliverPost(client *clientHandshake, cres ConnResources, crk *recordKeys, server *testServer, buf []byte) (requested bool, err error) {
	post := test.post
	if post == nil {
		post = rawMsg(tlsraw.HandshakeTypeKeyUpdate, 1)
	}
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	e.Bytes(post)
	e.SealRecord(&server.rk.out, rec, tlsraw.ContentTypeHandshake)
	if err = e.Err(); err != nil {
		return false, err
	}
	for msgs := post; len(msgs) > 0; {
		if tlsraw.HandshakeType(nextMessage(&msgs)[0]) == tlsraw.HandshakeTypeKeyUpdate {
			if err = server.common.asError(server.common.appUpdateOwn(&server.rk)); err != nil {
				return false, err
			}
		}
	}
	content, ct, err := crk.in.Open(buf[:e.Len()])
	if err != nil || ct != tlsraw.ContentTypeHandshake {
		return false, tlsraw.AlertBadRecordMAC
	}
	for len(content) > 0 {
		msg := nextMessage(&content)
		pending := len(content) > 0 || test.pending == tlsraw.HandshakeType(msg[0])
		req, alert, side := client.handlePost(crk, msg, pending)
		if side != SideOK {
			return false, test.clientFailed(client, cres, alert, side, false)
		}
		requested = requested || req
	}
	return requested, nil
}

// testServer is the server TestClientHandshake runs against: handshakeCommon's server side plus
// glue for the messages only a server writes, broken the way its clientTest says.
type testServer struct {
	test   *clientTest
	cfg    Config
	common handshakeCommon
	rk     recordKeys
	res    ConnResources
	sni    bool // The ClientHello named a server.
}

// hello answers the ClientHello message: it picks test.suite and test.group, or the client's
// first offers, makes the shared secret and keys and returns the ServerHello it sends. The
// ServerHello is the server's own, before test.tamper.
func (s *testServer) hello(clientHello, buf []byte) (serverHello []byte, err error) {
	test, server := s.test, &s.common
	var ch tlsraw.HelloClientMsg
	if _, err := ch.Decode(clientHello[tlsraw.SizeHeaderHandshake:]); err != nil {
		return nil, err
	}
	suite := cmp.Or(test.suite, binary.BigEndian.Uint16(ch.Suites()))
	var group uint16
	var clientShare []byte
	for exts := ch.Extensions(); len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return nil, err
		}
		exts = exts[len(ef.RawData()):]
		switch ef.Type() {
		case tlsraw.ExtServerName:
			s.sni = true
		case tlsraw.ExtSignatureAlgorithms:
			if err := server.asError(server.readSignatureAlgorithms(ef.Data())); err != nil {
				return nil, err
			}
		case tlsraw.ExtKeyShare:
			for list := ef.Data()[2:]; len(list) > 0 && clientShare == nil; {
				g, key, n, err := tlsraw.NextKeyShare(list, false)
				if err != nil {
					return nil, err
				} else if test.group == 0 || uint16(g) == test.group {
					group, clientShare = uint16(g), key
				}
				list = list[n:]
			}
		}
	}
	if clientShare == nil {
		return nil, errors.New("client sent no share of the server's group")
	}
	shareLen := 0
	for _, g := range s.res.KeyExchanges {
		if g.ID == group {
			shareLen = g.ServerShareLen
		}
	}
	if err := server.asError(server.useSuite(suite)); err != nil {
		return nil, err
	}
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	msg := e.StartMessage(tlsraw.HandshakeTypeServerHello)
	e.Uint16(tlsraw.VersionTLS12)
	if random := e.Reserve(tlsraw.SizeHelloRandom); test.hrr {
		copy(random, helloRetryRandom[:])
	} else {
		rand.Read(random)
	}
	e.Uint8(uint8(len(test.sid))) // legacy_session_id_echo.
	e.Bytes(test.sid)
	e.Uint16(cmp.Or(test.saySuite, suite))
	e.Uint8(0) // legacy_compression_method.
	exts := e.Open(2)
	if !slices.Contains(test.drop, tlsraw.ExtSupportedVersions) {
		e.SupportedVersions(true)
	}
	var share []byte
	if !slices.Contains(test.drop, tlsraw.ExtKeyShare) {
		ext := e.StartExtension(tlsraw.ExtKeyShare)
		share = e.KeyShareEntry(cmp.Or(test.sayGroup, group), shareLen)
		e.EndExtension(ext)
	} else {
		share = make([]byte, shareLen) // Keys are still made, for the server's side.
	}
	if _, alert, side := server.serverShared(group, share, clientShare); side != SideOK {
		return nil, server.asError(alert, side)
	}
	if test.extraIn == tlsraw.HandshakeTypeServerHello {
		e.Bytes(test.extra)
	}
	e.Close(exts, 2)
	serverHello = e.EndMessage(msg)
	if err := e.Err(); err != nil {
		return nil, err
	}
	return serverHello, server.asError(server.handshakeKeys(&s.rk, clientHello, serverHello))
}

// flight writes the server's messages after the ServerHello into buf and adds them to its
// transcript: EncryptedExtensions, a CertificateRequest when test.certReq, Certificate,
// CertificateVerify and Finished, but test.skip. It then derives the application secrets.
func (s *testServer) flight(buf []byte) ([]byte, error) {
	test := s.test
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	if test.skip != tlsraw.HandshakeTypeEncryptedExtensions {
		msg := e.StartMessage(tlsraw.HandshakeTypeEncryptedExtensions)
		exts := e.Open(2)
		if s.sni && !slices.Contains(test.drop, tlsraw.ExtServerName) {
			e.EndExtension(e.StartExtension(tlsraw.ExtServerName)) // Acknowledged empty.
		}
		if test.alpn != "" {
			e.ALPN(test.alpn)
		}
		if test.extraIn == tlsraw.HandshakeTypeEncryptedExtensions {
			e.Bytes(test.extra)
		}
		e.Close(exts, 2)
		s.common.addMessage(e.EndMessage(msg))
	}
	if test.certReq {
		msg := e.StartMessage(tlsraw.HandshakeTypeCertificateRequest)
		e.Uint8(uint8(len(test.crCtx)))
		e.Bytes(test.crCtx)
		exts := e.Open(2)
		if !slices.Contains(test.drop, tlsraw.ExtSignatureAlgorithms) {
			s.common.writeSignatureAlgorithms(&e)
		}
		if test.extraIn == tlsraw.HandshakeTypeCertificateRequest {
			e.Bytes(test.extra)
		}
		e.Close(exts, 2)
		s.common.addMessage(e.EndMessage(msg))
	}
	if test.skip != tlsraw.HandshakeTypeCertificate {
		if err := s.certificate(&e); err != nil {
			return nil, err
		}
	}
	if test.skip != tlsraw.HandshakeTypeCertificateVerify {
		if err := s.common.asError(s.common.writeCertificateVerify(&e, s.common.ownScheme())); err != nil {
			return nil, err
		}
	}
	if test.skip != tlsraw.HandshakeTypeFinished {
		s.common.writeFinished(&e)
	}
	s.common.deriveMaster()
	return buf[:e.Len()], e.Err()
}

// certificate writes the server's Certificate, with test.extra in its CertificateEntry's
// extensions when test.extraIn names it, which Encoder.Certificate never writes.
func (s *testServer) certificate(e *tlsraw.Encoder) error {
	if s.test.extraIn != tlsraw.HandshakeTypeCertificate {
		return s.common.asError(s.common.writeCertificate(e, nil, true))
	}
	leaf, err := s.cfg.Credential.CertView(0)
	if err != nil {
		return err
	}
	msg := e.StartMessage(tlsraw.HandshakeTypeCertificate)
	e.Uint8(0) // certificate_request_context.
	list := e.Open(3)
	entry := e.Open(3)
	e.Bytes(leaf)
	e.Close(entry, 3)
	exts := e.Open(2)
	e.Bytes(s.test.extra)
	e.Close(exts, 2)
	e.Close(list, 3)
	s.common.addMessage(e.EndMessage(msg))
	return e.Err()
}

// read opens the client's last flight with rk.in and reads it as a server requiring client
// authentication when test.certReq: exactly Certificate, CertificateVerify then Finished, or
// Finished alone. It then installs the client's application key.
func (s *testServer) read(rec []byte) error {
	content, ct, err := s.rk.in.Open(rec)
	if err != nil || ct != tlsraw.ContentTypeHandshake {
		return tlsraw.AlertBadRecordMAC
	}
	want := tlsraw.HandshakeTypeFinished
	if s.test.certReq {
		want = tlsraw.HandshakeTypeCertificate
	}
	for len(content) > 0 && err == nil {
		msg := nextMessage(&content)
		if typ := tlsraw.HandshakeType(msg[0]); typ != want {
			return fmt.Errorf("client sent %v, want %v", typ, want)
		}
		switch want {
		case tlsraw.HandshakeTypeCertificate:
			err, want = s.common.asError(s.common.certificateSet(msg)), tlsraw.HandshakeTypeCertificateVerify
		case tlsraw.HandshakeTypeCertificateVerify:
			err, want = s.common.asError(s.common.certificateVerify(msg)), tlsraw.HandshakeTypeFinished
		default:
			err, want = s.common.asError(s.common.readFinished(msg)), 0
		}
	}
	if err != nil {
		return err
	} else if want != 0 {
		return fmt.Errorf("client flight ends before %v", want)
	}
	return s.common.asError(s.common.appInstallPeer(&s.rk))
}

// readKeyUpdate opens the client's KeyUpdate record, which must not request the server's, and
// updates the server's read key.
func (s *testServer) readKeyUpdate(rec []byte) error {
	content, ct, err := s.rk.in.Open(rec)
	if err != nil || ct != tlsraw.ContentTypeHandshake {
		return tlsraw.AlertBadRecordMAC
	} else if want := rawMsg(tlsraw.HandshakeTypeKeyUpdate, 0); !bytes.Equal(content, want) {
		return fmt.Errorf("client KeyUpdate % x, want % x", content, want)
	}
	_, alert, side := s.common.readKeyUpdate(&s.rk, content)
	return s.common.asError(alert, side)
}

// rawMsg encodes a handshake message of typ with body.
func rawMsg(typ tlsraw.HandshakeType, body ...byte) []byte {
	n := len(body)
	return append([]byte{byte(typ), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

// deliver seals the server's flight into one record with srk.out after test.tamper, and has
// the client open it with crk.in and handle each message with what follows it pending.
func (test *clientTest) deliver(client *clientHandshake, cres ConnResources, crk, srk *recordKeys, flight, buf []byte) error {
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	start := e.Len()
	e.Bytes(flight)
	for msgs := buf[start:e.Len()]; len(msgs) > 0; {
		test.flip(nextMessage(&msgs))
	}
	e.SealRecord(&srk.out, rec, tlsraw.ContentTypeHandshake)
	if err := e.Err(); err != nil {
		return err
	}
	content, ct, err := crk.in.Open(buf[:e.Len()])
	if err != nil || ct != tlsraw.ContentTypeHandshake {
		return tlsraw.AlertBadRecordMAC
	}
	for len(content) > 0 {
		msg := nextMessage(&content)
		pending := len(content) > 0 || test.pending == tlsraw.HandshakeType(msg[0])
		if alert, side := client.handle(crk, msg, pending); side != SideOK {
			return test.clientFailed(client, cres, alert, side, false)
		}
	}
	return nil
}

// clientFailed checks a client that failed with alert and side wiped its handshake from res and
// sends test.wantAlert, or its error itself when an alert and wantAlert is unset, in plaintext only
// when plain: it failed before installing write keys. It returns the client's error, or what the client got wrong.
func (test *clientTest) clientFailed(client *clientHandshake, res ConnResources, alert tlsraw.AlertDescription, side AlertSide, plain bool) error {
	err := client.errReason(alert, side)
	want, ok := err.(tlsraw.AlertDescription)
	if !ok || test.wantAlert != tlsraw.AlertCloseNotify {
		want = test.wantAlert // Unset is close_notify, which no failure sends.
	}
	if side != SideSent || alert != want {
		return fmt.Errorf("client failed with %v sending alert %v (%v), want %v", err, alert, side, want)
	} else if keyed(res) || !internal.IsZeroed(res.HandshakeBuf...) {
		return errors.New("handshake survived the client's failure")
	} else if client.plainAlert() != plain {
		return fmt.Errorf("client plainAlert=%v after failing, want %v", client.plainAlert(), plain)
	}
	return err
}

// errReason is the error a client call failing with alert and side reports: its local error,
// else the alert. nil when side is SideOK.
func (hs *clientHandshake) errReason(alert tlsraw.AlertDescription, side AlertSide) error {
	return side.error(alert, hs.localErr())
}

// flip inverts byte tamperAt of msg's body when msg is the one the server tampers with.
func (test *clientTest) flip(msg []byte) {
	if tlsraw.HandshakeType(msg[0]) != test.tamper {
		return
	}
	body := msg[tlsraw.SizeHeaderHandshake:]
	i := test.tamperAt
	if i < 0 {
		i += len(body)
	}
	body[i] ^= 0xff
}

// tampered returns a copy of msg, the server's, as the client receives it.
func (test *clientTest) tampered(typ tlsraw.HandshakeType, msg []byte) []byte {
	msg = bytes.Clone(msg)
	if tlsraw.HandshakeType(msg[0]) == typ {
		test.flip(msg)
	}
	return msg
}

// rawExt encodes an extension of typ holding data.
func rawExt(typ tlsraw.ExtensionType, data ...byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(data) >> 8), byte(len(data))}, data...)
}

const (
	hybridX           = 32 // X25519 share and shared secret.
	hybridClientShare = mlkem.EncapsulationKeySize768 + hybridX
	hybridServerShare = mlkem.CiphertextSize768 + hybridX
	hybridShared      = mlkem.SharedKeySize + hybridX
)

// testHybrid is the X25519MLKEM768 group: every length differs from X25519's and from each
// other, and its server share is encapsulated to the client's.
func testHybrid() KeyExchange {
	return KeyExchange{ID: uint16(tlsraw.GroupX25519MLKEM768), ClientShareLen: hybridClientShare,
		ServerShareLen: hybridServerShare, SharedLen: hybridShared, Exchanger: &x25519MLKEM768{x: rfc8448.NewX25519()}}
}

// x25519MLKEM768 is the hybrid of draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 then X25519 in each
// share and in the shared secret. Unkeyed, ClientShared fails with [lneto.ErrBadState].
type x25519MLKEM768 struct {
	dk *mlkem.DecapsulationKey768
	x  Exchanger
}

// ClientGenerateRekey leaves h unkeyed on error. The ML-KEM seed is read from rand, then the X25519 key.
func (h *x25519MLKEM768) ClientGenerateRekey(dstClientShare []byte, rand io.Reader) (int, error) {
	h.dk = nil
	if len(dstClientShare) < hybridClientShare {
		return 0, lneto.ErrShortBuffer
	}
	var seed [mlkem.SeedSize]byte
	_, err := io.ReadFull(rand, seed[:])
	if err == nil {
		h.dk, err = mlkem.NewDecapsulationKey768(seed[:])
	}
	clear(seed[:])
	if err != nil {
		return 0, err
	}
	n := copy(dstClientShare, h.dk.EncapsulationKey().Bytes())
	nx, err := h.x.ClientGenerateRekey(dstClientShare[n:], rand)
	if err != nil {
		h.dk = nil
		return 0, err
	}
	return n + nx, nil
}

// ServerSharedRekey encapsulates with crypto/rand, not rand: no test reproduces a server share.
func (h *x25519MLKEM768) ServerSharedRekey(dstServerShare, dstShared, clientShare []byte, rand io.Reader) (nShare, nShared int, err error) {
	if len(dstServerShare) < hybridServerShare || len(dstShared) < hybridShared {
		return 0, 0, lneto.ErrShortBuffer
	} else if len(clientShare) != hybridClientShare {
		return 0, 0, lneto.ErrMismatchLen
	}
	ek, err := mlkem.NewEncapsulationKey768(clientShare[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return 0, 0, err
	}
	shared, ct := ek.Encapsulate()
	nShare, nShared = copy(dstServerShare, ct), copy(dstShared, shared)
	clear(shared)
	nx, nxShared, err := h.x.ServerSharedRekey(dstServerShare[nShare:], dstShared[nShared:], clientShare[mlkem.EncapsulationKeySize768:], rand)
	if err != nil {
		return 0, 0, err
	}
	return nShare + nx, nShared + nxShared, nil
}

func (h *x25519MLKEM768) ClientShared(dstShared, serverShare []byte) (int, error) {
	if h.dk == nil {
		return 0, lneto.ErrBadState
	} else if len(dstShared) < hybridShared {
		return 0, lneto.ErrShortBuffer
	} else if len(serverShare) != hybridServerShare {
		return 0, lneto.ErrMismatchLen
	}
	shared, err := h.dk.Decapsulate(serverShare[:mlkem.CiphertextSize768])
	if err != nil {
		return 0, err
	}
	n := copy(dstShared, shared)
	clear(shared)
	nx, err := h.x.ClientShared(dstShared[n:], serverShare[mlkem.CiphertextSize768:])
	if err != nil {
		return 0, err
	}
	return n + nx, nil
}

// Zeroize drops both keys, leaving them to the garbage collector: crypto/mlkem offers no wipe.
func (h *x25519MLKEM768) Zeroize() {
	h.dk = nil
	h.x.Zeroize()
}

// TestClientHello configures a client from a mutated valid baseline and checks the ClientHello
// it writes offers exactly what its Config and ConnResources describe, or that configure refuses
// hellos HandshakeBuf could not fit, a hello a record could not fit, or a client flight a record could not fit.
func TestClientHello(t *testing.T) {
	errEntropy := errors.New("test: no entropy")
	// big makes a hello of about 700 bytes.
	big := func(cfg *Config) {
		label := strings.Repeat("a", 63)
		cfg.SendServerName = label + "." + label + "." + label + "." + label // 255 bytes, each label at its limit.
		cfg.ALPN = strings.Repeat("b", 255)
		cfg.Schemes = make([]uint16, maxOfferedScheme)
		for i := range cfg.Schemes {
			cfg.Schemes[i] = 0x0800 + uint16(i)
		}
	}
	// huge adds a hybrid share to big so both hellos pass minHandshakeBuf.
	huge := func(cfg *Config, res *ConnResources) {
		big(cfg)
		res.KeyExchanges = append(res.KeyExchanges, testHybrid())
	}
	tests := []struct {
		name    string
		mutate  func(cfg *Config, res *ConnResources) // On the valid baseline; nil keeps it.
		wantErr error                                 // First error of configure, then writeHello.
	}{
		{name: "baseline"},
		{name: "two groups", mutate: func(_ *Config, res *ConnResources) {
			res.KeyExchanges = append(res.KeyExchanges, testHybrid())
		}},
		{name: "ALPN", mutate: func(cfg *Config, _ *ConnResources) { cfg.ALPN = "h2" }},
		{name: "no SNI", mutate: func(cfg *Config, _ *ConnResources) { cfg.SendServerName = "" }},
		{name: "most schemes", mutate: func(cfg *Config, res *ConnResources) {
			big(cfg)
			cfg.SendServerName, cfg.ALPN = "", ""
		}},
		// The hello is kept at the start of HandshakeBuf for the transcript, the ServerHello arrives behind it.
		{name: "hellos fill HandshakeBuf", mutate: func(cfg *Config, res *ConnResources) {
			huge(cfg, res)
			res.HandshakeBuf = make([]byte, clientHelloLen(cfg, res)+serverHelloLen(res))
		}},
		{name: "hellos past HandshakeBuf", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, res *ConnResources) {
			huge(cfg, res)
			res.HandshakeBuf = make([]byte, clientHelloLen(cfg, res)+serverHelloLen(res)-1)
		}},
		// The client flight is one record: Certificate with the chain, a CertificateVerify and Finished.
		{name: "flight past record", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *ConnResources) {
			cfg.Credential = &testCred{cert: make([]byte, tlsraw.MaxPlaintext)}
		}},
		// Entropy.
		{name: "entropy fails", wantErr: errEntropy, mutate: func(cfg *Config, _ *ConnResources) {
			cfg.Entropy = func([]byte) (int, error) { return 0, errEntropy }
		}},
		{name: "entropy short", wantErr: io.ErrUnexpectedEOF, mutate: func(cfg *Config, _ *ConnResources) {
			cfg.Entropy = func(b []byte) (int, error) { return len(b) - 1, nil }
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, res := testConfig(nil), testResources()
			if test.mutate != nil {
				test.mutate(&cfg, &res)
			}
			if err := runClientHello(&cfg, res); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
		})
	}
}

// runClientHello configures a client with cfg and res, writes its ClientHello into a buffer of
// exactly the length clientHelloLen gives and checks it offers exactly what cfg and res
// describe. It returns the first error of configure or writeHello, or what the hello gets wrong.
func runClientHello(cfg *Config, res ConnResources) error {
	var hs clientHandshake
	if err := hs.configure(cfg, res); err != nil {
		return err
	}
	var e tlsraw.Encoder
	out := make([]byte, tlsraw.SizeHeaderRecord+clientHelloLen(cfg, &res))
	e.Reset(out, 0)
	if alert, side := hs.writeHello(&e); side != SideOK {
		err := hs.errReason(alert, side)
		if keyed(res) {
			return errors.New("key shares survived a failed hello")
		} else if alert != tlsraw.AlertInternalError { // Only local failures stop a hello.
			return fmt.Errorf("failed hello calls for alert %v, want internal_error", alert)
		} else if !hs.failed() {
			return errors.New("hello failed without failing the handshake")
		}
		return err
	} else if !keyed(res) {
		return errors.New("hello sent key shares it does not hold")
	}
	rec := out[:e.Len()]
	if len(rec) < tlsraw.SizeHeaderRecord || tlsraw.ContentType(rec[0]) != tlsraw.ContentTypeHandshake ||
		int(binary.BigEndian.Uint16(rec[3:])) != len(rec)-tlsraw.SizeHeaderRecord {
		return fmt.Errorf("bad record header % x", rec[:min(len(rec), tlsraw.SizeHeaderRecord)])
	}
	msg := rec[tlsraw.SizeHeaderRecord:]
	if tlsraw.HandshakeType(msg[0]) != tlsraw.HandshakeTypeClientHello ||
		int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) != len(msg)-tlsraw.SizeHeaderHandshake {
		return fmt.Errorf("bad handshake header % x", msg[:tlsraw.SizeHeaderHandshake])
	} else if want := clientHelloLen(cfg, &res); len(msg) != want {
		return fmt.Errorf("hello is %d bytes, clientHelloLen says %d", len(msg), want)
	}
	var ch tlsraw.HelloClientMsg
	body := msg[tlsraw.SizeHeaderHandshake:]
	if n, err := ch.Decode(body); err != nil || n != len(body) {
		return fmt.Errorf("decode consumed %d of %d bytes: %v", n, len(body), err)
	} else if binary.BigEndian.Uint16(body) != tlsraw.VersionTLS12 || len(ch.SessionID()) != 0 || !bytes.Equal(ch.Compressions(), []byte{0}) {
		return errors.New("bad legacy fields")
	}
	var suites, groups []uint16
	for i := range res.Suites {
		suites = append(suites, res.Suites[i].ID)
	}
	for i := range res.KeyExchanges {
		groups = append(groups, res.KeyExchanges[i].ID)
	}
	if got := beUint16s(ch.Suites()); !slices.Equal(got, suites) {
		return fmt.Errorf("offers suites %#x, want %#x", got, suites)
	}
	wantSNI := cfg.SendServerName != ""
	var seen extSeen
	var vld lneto.Validator
	var gotSNI, gotALPN bool
	for exts := ch.Extensions(); len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return err
		}
		exts = exts[len(ef.RawData()):]
		if err := hs.errReason(checkExt(ef, &vld, false, &seen)); err != nil {
			return fmt.Errorf("extension %d: %w", ef.Type(), err)
		}
		data := ef.Data()
		switch ef.Type() {
		case tlsraw.ExtSupportedVersions:
			if !bytes.Equal(data, []byte{2, 3, 4}) {
				return fmt.Errorf("supported_versions % x, want TLS 1.3 only", data)
			}
		case tlsraw.ExtSupportedGroups:
			if got := beUint16s(data[2:]); !slices.Equal(got, groups) {
				return fmt.Errorf("supported_groups %#x, want %#x", got, groups)
			}
		case tlsraw.ExtSignatureAlgorithms:
			if got := beUint16s(data[2:]); !slices.Equal(got, cfg.Schemes) {
				return fmt.Errorf("signature_algorithms %#x, want %#x", got, cfg.Schemes)
			}
		case tlsraw.ExtKeyShare:
			for i, list := 0, data[2:]; len(list) > 0; i++ {
				group, key, n, err := tlsraw.NextKeyShare(list, false)
				if err != nil {
					return err
				} else if i >= len(res.KeyExchanges) || uint16(group) != groups[i] || len(key) != res.KeyExchanges[i].ClientShareLen {
					return fmt.Errorf("key share %d: group %#x of %d bytes is not the KeyExchange's", i, group, len(key))
				}
				list = list[n:]
			}
		case tlsraw.ExtServerName:
			gotSNI = true
			if host := data[5:]; !wantSNI || string(host) != cfg.SendServerName {
				return fmt.Errorf("server_name %q sent for %q", host, cfg.SendServerName)
			}
		case tlsraw.ExtALPN:
			gotALPN = true
			if name := data[3:]; string(name) != cfg.ALPN {
				return fmt.Errorf("ALPN %q, want %q", name, cfg.ALPN)
			}
		default:
			return fmt.Errorf("extension %d not offered by a client", ef.Type())
		}
	}
	if gotSNI != wantSNI || gotALPN != (cfg.ALPN != "") {
		return fmt.Errorf("server_name sent=%v want %v, ALPN sent=%v want %v", gotSNI, wantSNI, gotALPN, cfg.ALPN != "")
	}
	for _, typ := range []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions, tlsraw.ExtSupportedGroups, tlsraw.ExtSignatureAlgorithms, tlsraw.ExtKeyShare} {
		if !seen.has(typ) {
			return fmt.Errorf("required extension %d not sent", typ)
		}
	}
	return nil
}

// beUint16s reads a list of big endian 16-bit values.
func beUint16s(b []byte) []uint16 {
	var v []uint16
	for ; len(b) >= 2; b = b[2:] {
		v = append(v, binary.BigEndian.Uint16(b))
	}
	return v
}

// lifeOp is one clientHandshake lifecycle operation.
type lifeOp uint8

const (
	opConfigure lifeOp = iota + 1
	opReset
	opHello
	opHandleBad // A Finished where a ServerHello is due.
	opEnd
	opFail  // fail called directly, as the handler does on a bad record.
	opPlain // Asks plainAlert: nil when an alert may go plaintext, else errNotPlain.
)

// errNotPlain is plainAlert refusing a plaintext alert.
var errNotPlain = errors.New("test: alert must not go plaintext")

func (op lifeOp) String() string {
	return [...]string{opConfigure: "configure", opReset: "reset", opHello: "hello", opHandleBad: "handleBad", opEnd: "end",
		opFail: "fail", opPlain: "plain"}[op]
}

type lifeStep struct {
	op      lifeOp
	wantErr error
}

// TestClientHandshakeLifecycle drives clientHandshake through sequences of lifecycle
// operations from its zero value, each called in a state it is valid in. configure must be
// refused mid handshake, a failure must wipe the key shares at once, and only reset may
// leave a failed handshake or reuse its resources.
func TestClientHandshakeLifecycle(t *testing.T) {
	tests := []struct {
		name  string
		steps []lifeStep
	}{
		{name: "reset before configure", steps: []lifeStep{{opPlain, errNotPlain}, {opReset, nil}, {opConfigure, nil}, {opPlain, nil}, {opHello, nil}}},
		{name: "configure then hello", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}}},
		{name: "reconfigure zeroed", steps: []lifeStep{{opConfigure, nil}, {opConfigure, nil}, {opHello, nil}}},
		{name: "configure mid handshake", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opConfigure, lneto.ErrBadState}}},
		{name: "reset allows configure", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opReset, nil}, {opConfigure, nil}, {opHello, nil}}},
		{name: "failed until reset", steps: []lifeStep{
			{opConfigure, nil}, {opHello, nil}, {opHandleBad, tlsraw.AlertUnexpectedMessage}, {opConfigure, lneto.ErrBadState},
			{opReset, nil}, {opHello, nil},
		}},
		// end closes a running handshake and keeps a failed one failed; either way only reset leaves.
		{name: "end mid handshake", steps: []lifeStep{
			{opConfigure, nil}, {opHello, nil}, {opEnd, nil}, {opConfigure, lneto.ErrBadState}, {opReset, nil}, {opHello, nil},
		}},
		{name: "end after failure", steps: []lifeStep{
			{opConfigure, nil}, {opHello, nil}, {opHandleBad, tlsraw.AlertUnexpectedMessage}, {opPlain, nil}, {opEnd, nil},
			{opPlain, nil}, {opConfigure, lneto.ErrBadState}, {opReset, nil}, {opConfigure, nil}, {opHello, nil},
		}},
		// A closed hs failing after must not pass for one that never keyed: end wiped the keys.
		{name: "fail after end", steps: []lifeStep{
			{opConfigure, nil}, {opHello, nil}, {opPlain, nil}, {opEnd, nil}, {opPlain, errNotPlain},
			{opFail, nil}, {opPlain, errNotPlain}, {opReset, nil}, {opPlain, nil}, {opHello, nil},
		}},
	}
	cfg := testConfig(nil)
	finished := []byte{byte(tlsraw.HandshakeTypeFinished), 0, 0, 0}
	buf := make([]byte, tlsraw.MaxRecord)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var hs clientHandshake
			var rk recordKeys
			res := testResources()
			for i, step := range test.steps {
				var e tlsraw.Encoder
				e.Reset(buf, 0)
				var err error
				wasFailed := hs.failed()
				switch step.op {
				case opConfigure:
					err = hs.configure(&cfg, res)
				case opReset:
					hs.reset(&rk)
				case opHello:
					err = hs.errReason(hs.writeHello(&e))
				case opHandleBad:
					err = hs.errReason(hs.handle(&rk, finished, false))
				case opEnd:
					hs.end(&rk)
					if !hs.ended() || hs.failed() != wasFailed {
						t.Fatalf("step %d %v: ended=%v failed=%v, was failed %v", i, step.op, hs.ended(), hs.failed(), wasFailed)
					}
				case opFail:
					hs.fail()
				case opPlain:
					if !hs.plainAlert() {
						err = errNotPlain
					}
				}
				if err != step.wantErr {
					t.Fatalf("step %d %v: want error %v, got %v", i, step.op, step.wantErr, err)
				}
				failed := err != nil && err != lneto.ErrBadState && step.op != opPlain
				wiping := step.op == opReset || step.op == opEnd
				if (failed || wiping) && keyed(res) {
					t.Fatalf("step %d %v: key shares survived", i, step.op)
				} else if wiping && (rk.in.HasKeys() || rk.out.HasKeys()) {
					t.Fatalf("step %d %v: record keys survived", i, step.op)
				}
			}
		})
	}
}
