package tlsauto

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

type clientTest struct {
	name         string
	client       func(cfg *Config, res *ConnResources) // Changes the client's valid baseline; nil keeps it.
	suite, group uint16                                // Server's pick; 0 for the client's first offer.
	saySuite     uint16                                // Suite the ServerHello claims; 0 tells the truth.
	sayGroup     uint16                                // Group of the ServerHello key share; 0 tells the truth.
	hrr          bool                                  // ServerHello carries the HelloRetryRequest random.
	alpn         string                                // Protocol the server selects in EncryptedExtensions; "" for none.
	certReq      bool                                  // Server sends a CertificateRequest.
	crCtx        []byte                                // certificate_request_context of the CertificateRequest.
	drop         []tlsraw.ExtensionType                // Extensions the server leaves out; each lives in one server message.
	extraIn      tlsraw.HandshakeType                  // Message the server appends extra to.
	extra        []byte                                // Encoded extension appended to extraIn's extensions.
	pending      tlsraw.HandshakeType                  // Message handed to the client with handshake bytes pending behind it.
	tamper       tlsraw.HandshakeType                  // Message the server flips one byte of, after adding it to its transcript.
	tamperAt     int                                   // Body offset of the flipped byte, from the end when negative.
	wantErr      error                                 // First error of the client, nil for a handshake it completes.
}

// TestClientHandshake runs a client against a server made of handshakeCommon's server side and
// test glue that answers the client's real flights. Each row breaks one thing a server sends.
func TestClientHandshake(t *testing.T) {
	const (
		sh = tlsraw.HandshakeTypeServerHello
		ee = tlsraw.HandshakeTypeEncryptedExtensions
		cr = tlsraw.HandshakeTypeCertificateRequest
	)
	p256 := KeyExchange{ID: uint16(tlsraw.GroupSECP256R1), ClientShareLen: 65, ServerShareLen: 65, SharedLen: 32}
	withALPN := func(cfg *Config, _ *ConnResources) { cfg.ALPN = "h2" }
	noSNI := func(cfg *Config, _ *ConnResources) { cfg.ServerName = "" }
	share := []byte{0, 0x1d, 0, 1, 9} // A well formed server KeyShareEntry, for where none belongs.
	tests := []clientTest{
		{name: "sha256"},
		{name: "sha384", suite: suiteAES256},
		{name: "second group", group: p256.ID, client: func(_ *Config, res *ConnResources) {
			g := p256
			g.Exchanger = &testECDH{curve: ecdh.P256()}
			res.KeyExchanges = append(res.KeyExchanges, g)
		}},
		// ServerHello.
		{name: "suite not offered", saySuite: uint16(tlsraw.SuiteChaCha20Poly1305SHA256), wantErr: tlsraw.AlertIllegalParameter},
		{name: "suite switched", saySuite: suiteAES256, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "group not offered", sayGroup: p256.ID, wantErr: tlsraw.AlertIllegalParameter},
		{name: "HelloRetryRequest", hrr: true, wantErr: errHelloRetry},
		{name: "no supported_versions", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, wantErr: tlsraw.AlertProtocolVersion},
		// RFC 8446 4.2.1: a version the client did not offer.
		{name: "TLS 1.2 selected", drop: []tlsraw.ExtensionType{tlsraw.ExtSupportedVersions}, extraIn: sh, extra: rawExt(tlsraw.ExtSupportedVersions, 3, 3),
			wantErr: tlsraw.AlertIllegalParameter},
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
		// CertificateRequest.
		{name: "CertificateRequest", certReq: true},
		// RFC 8446 4.3.2: empty outside post-handshake authentication, which is never offered.
		{name: "CertificateRequest context", certReq: true, crCtx: []byte{1}, wantErr: tlsraw.AlertIllegalParameter},
		{name: "CertificateRequest without signature_algorithms", certReq: true, drop: []tlsraw.ExtensionType{tlsraw.ExtSignatureAlgorithms},
			wantErr: tlsraw.AlertMissingExtension},
		// RFC 8446 4.3.2: clients ignore unrecognized extensions.
		{name: "CertificateRequest unknown extension", certReq: true, extraIn: cr, extra: rawExt(tlsraw.ExtCertificateAuthorities, 0, 0)},
		{name: "key_share in CertificateRequest", certReq: true, extraIn: cr, extra: rawExt(tlsraw.ExtKeyShare, share...),
			wantErr: tlsraw.AlertIllegalParameter},
		{name: "CertificateRequest length", certReq: true, tamper: cr, tamperAt: 1, wantErr: tlsraw.AlertDecodeError},
	}
	scfg := testConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(&scfg); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
		})
	}
}

// run has a client from the valid baseline, changed by test.client, handshake with a server
// configured by scfg that breaks what test says. It returns the client's first error or what
// the handshake got wrong.
func (test *clientTest) run(scfg *Config) error {
	ccfg, cres := testConfig(nil), testResources()
	if test.client != nil {
		test.client(&ccfg, &cres)
	}
	server := testServer{test: test, res: testResources()}
	server.res.KeyExchanges = append(server.res.KeyExchanges, KeyExchange{ID: uint16(tlsraw.GroupSECP256R1),
		ClientShareLen: 65, ServerShareLen: 65, SharedLen: 32, Exchanger: &testECDH{curve: ecdh.P256()}})
	var client clientHandshake
	var crk recordKeys
	if err := client.configure(&ccfg, cres); err != nil {
		return fmt.Errorf("client configure: %w", err)
	} else if err = server.common.configure(scfg, server.res, false); err != nil {
		return fmt.Errorf("server configure: %w", err)
	}
	var e tlsraw.Encoder
	e.Reset(cres.WriteBuf, 0)
	if err := client.writeHello(&e); err != nil {
		return fmt.Errorf("client hello: %w", err)
	}
	buf, flightBuf := make([]byte, 4096), make([]byte, 4096)
	const sh = tlsraw.HandshakeTypeServerHello
	serverHello, err := server.hello(cres.WriteBuf[tlsraw.SizeHeaderRecord:e.Len()], buf)
	if err != nil {
		return fmt.Errorf("server hello: %w", err)
	} else if err = client.handle(&crk, test.tampered(sh, serverHello), test.pending == sh); err != nil {
		if keyed(cres) {
			return errors.New("key shares survived a failed handshake")
		}
		return err
	} else if keyed(cres) {
		return errors.New("key shares survived the ServerHello")
	} else if err = sealOpen(buf, &crk.out, &server.rk.in); err != nil {
		return err // The server's flight checks the other direction.
	}
	flight, err := server.flight(flightBuf)
	if err != nil {
		return fmt.Errorf("server flight: %w", err)
	} else if err = test.deliver(&client, &crk, &server.rk, flight, buf); err != nil {
		return err
	} else if client.alpn() != (ccfg.ALPN != "") || client.certRequested() != test.certReq {
		return fmt.Errorf("client negotiated ALPN=%v certRequested=%v, want %v %v",
			client.alpn(), client.certRequested(), ccfg.ALPN != "", test.certReq)
	}
	return nil
}

// testServer is the server TestClientHandshake runs against: handshakeCommon's server side plus
// glue for the messages only a server writes, broken the way its clientTest says.
type testServer struct {
	test   *clientTest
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
			if err := server.readSignatureAlgorithms(ef.Data()); err != nil {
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
	if err := server.useSuite(suite); err != nil {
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
	e.Uint8(0) // Echo of the client's empty legacy_session_id.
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
	if _, err := server.serverShared(group, share, clientShare); err != nil {
		return nil, err
	}
	if test.extraIn == tlsraw.HandshakeTypeServerHello {
		e.Bytes(test.extra)
	}
	e.Close(exts, 2)
	serverHello = e.EndMessage(msg)
	if err := e.Err(); err != nil {
		return nil, err
	}
	return serverHello, server.handshakeKeys(&s.rk, clientHello, serverHello)
}

// flight writes the server's messages after the ServerHello into buf and adds them to its
// transcript: EncryptedExtensions, then a CertificateRequest when test.certReq.
func (s *testServer) flight(buf []byte) ([]byte, error) {
	test := s.test
	var e tlsraw.Encoder
	e.Reset(buf, 0)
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
	if test.certReq {
		msg = e.StartMessage(tlsraw.HandshakeTypeCertificateRequest)
		e.Uint8(uint8(len(test.crCtx)))
		e.Bytes(test.crCtx)
		exts = e.Open(2)
		if !slices.Contains(test.drop, tlsraw.ExtSignatureAlgorithms) {
			s.common.writeSignatureAlgorithms(&e)
		}
		if test.extraIn == tlsraw.HandshakeTypeCertificateRequest {
			e.Bytes(test.extra)
		}
		e.Close(exts, 2)
		s.common.addMessage(e.EndMessage(msg))
	}
	return buf[:e.Len()], e.Err()
}

// deliver seals the server's flight into one record with srk.out after test.tamper, and has
// the client open it with crk.in and handle each message with what follows it pending.
func (test *clientTest) deliver(client *clientHandshake, crk, srk *recordKeys, flight, buf []byte) error {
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
		if err := client.handle(crk, msg, pending); err != nil {
			return err
		}
	}
	return nil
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

// TestClientHello configures a client from a mutated valid baseline and checks the ClientHello
// it writes offers exactly what its Config and ConnResources describe, or that configure refuses
// resources a hello or the client's last flight could not fit.
func TestClientHello(t *testing.T) {
	errEntropy := errors.New("test: no entropy")
	// big makes a hello of about 700 bytes, larger than minWriteBuf.
	big := func(cfg *Config) {
		cfg.ServerName = strings.Repeat("a", 255)
		cfg.ALPN = strings.Repeat("b", 255)
		cfg.Schemes = make([]uint16, maxOfferedScheme)
		for i := range cfg.Schemes {
			cfg.Schemes[i] = 0x0800 + uint16(i)
		}
	}
	tests := []struct {
		name    string
		mutate  func(cfg *Config, res *ConnResources) // On the valid baseline; nil keeps it.
		wantErr error                                 // First error of configure, then writeHello.
	}{
		{name: "baseline"},
		{name: "two groups", mutate: func(_ *Config, res *ConnResources) {
			res.KeyExchanges = append(res.KeyExchanges, KeyExchange{ID: uint16(tlsraw.GroupSECP256R1),
				ClientShareLen: 65, ServerShareLen: 65, SharedLen: 32, Exchanger: &testECDH{curve: ecdh.P256()}})
		}},
		{name: "ALPN", mutate: func(cfg *Config, _ *ConnResources) { cfg.ALPN = "h2" }},
		{name: "no server name", mutate: func(cfg *Config, _ *ConnResources) { cfg.ServerName = "" }},
		// RFC 6066 3: HostName is a DNS name, never an IP literal. The Verifier still checks it.
		{name: "IPv4 server name", mutate: func(cfg *Config, _ *ConnResources) { cfg.ServerName = "10.0.0.1" }},
		{name: "IPv6 server name", mutate: func(cfg *Config, _ *ConnResources) { cfg.ServerName = "::1" }},
		{name: "most schemes", mutate: func(cfg *Config, res *ConnResources) {
			big(cfg)
			cfg.ServerName, cfg.ALPN = "", ""
		}},
		// Buffer bounds: the hello is written into WriteBuf as a record and kept in certBuf.
		{name: "hello fills buffers", mutate: func(cfg *Config, res *ConnResources) {
			big(cfg)
			n := clientHelloLen(cfg, res)
			res.WriteBuf = make([]byte, tlsraw.SizeHeaderRecord+n)
			res.HandshakeBuf = make([]byte, 2*n)
		}},
		{name: "hello past WriteBuf", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, res *ConnResources) {
			big(cfg)
			res.WriteBuf = make([]byte, tlsraw.SizeHeaderRecord+clientHelloLen(cfg, res)-1)
		}},
		{name: "hello past certBuf", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, res *ConnResources) {
			big(cfg)
			n := clientHelloLen(cfg, res)
			res.WriteBuf = make([]byte, 2*n)
			res.HandshakeBuf = make([]byte, 2*n-2)
		}},
		// Client flight bounds: Certificate with the chain, a CertificateVerify and Finished in one record.
		{name: "flight fits", mutate: func(cfg *Config, res *ConnResources) {
			cfg.Credential = &testCred{cert: make([]byte, 100)}
			res.WriteBuf = make([]byte, 1024)
		}},
		{name: "flight past WriteBuf", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *ConnResources) {
			cfg.Credential = &testCred{cert: make([]byte, 100)}
		}},
		{name: "flight past record", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, res *ConnResources) {
			cfg.Credential = &testCred{cert: make([]byte, tlsraw.MaxPlaintext)}
			res.WriteBuf = make([]byte, 2*tlsraw.MaxPlaintext)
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

// runClientHello configures a client with cfg and res, writes its ClientHello and checks it
// offers exactly what cfg and res describe. It returns the first error of configure or
// writeHello, or what the hello gets wrong.
func runClientHello(cfg *Config, res ConnResources) error {
	var hs clientHandshake
	if err := hs.configure(cfg, res); err != nil {
		return err
	}
	var e tlsraw.Encoder
	e.Reset(res.WriteBuf, 0)
	if err := hs.writeHello(&e); err != nil {
		if keyed(res) {
			return errors.New("key shares survived a failed hello")
		} else if hs.writeHello(&e) != lneto.ErrBadState {
			return errors.New("hello written again after failing")
		}
		return err
	} else if !keyed(res) {
		return errors.New("hello sent key shares it does not hold")
	}
	rec := res.WriteBuf[:e.Len()]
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
	addr, err := netip.ParseAddr(cfg.ServerName)
	wantSNI := cfg.ServerName != "" && err != nil
	var seen extSeen
	var vld lneto.Validator
	var gotSNI, gotALPN bool
	for exts := ch.Extensions(); len(exts) > 0; {
		ef, err := tlsraw.NewExtensionFrame(exts)
		if err != nil {
			return err
		}
		exts = exts[len(ef.RawData()):]
		if err := checkExt(ef, &vld, false, &seen); err != nil {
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
			if host := data[5:]; !wantSNI || string(host) != cfg.ServerName {
				return fmt.Errorf("server_name %q sent for %q (address %v)", host, cfg.ServerName, addr)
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
	opFlight
)

func (op lifeOp) String() string {
	return [...]string{opConfigure: "configure", opReset: "reset", opHello: "hello", opHandleBad: "handleBad", opFlight: "flight"}[op]
}

type lifeStep struct {
	op      lifeOp
	wantErr error
}

// TestClientHandshakeLifecycle drives clientHandshake through sequences of lifecycle
// operations from its zero value. Each operation must be refused outside the states it is
// valid in, a failure must wipe the key shares at once, and only reset may leave a failed
// handshake or reuse its resources.
func TestClientHandshakeLifecycle(t *testing.T) {
	tests := []struct {
		name  string
		steps []lifeStep
	}{
		{name: "hello before configure", steps: []lifeStep{{opHello, lneto.ErrBadState}}},
		{name: "reset before configure", steps: []lifeStep{{opReset, nil}, {opHello, lneto.ErrBadState}}},
		{name: "configure then hello", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}}},
		{name: "reconfigure zeroed", steps: []lifeStep{{opConfigure, nil}, {opConfigure, nil}, {opHello, nil}}},
		{name: "hello twice", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opHello, lneto.ErrBadState}}},
		{name: "configure mid handshake", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opConfigure, lneto.ErrBadState}}},
		{name: "reset allows configure", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opReset, nil}, {opConfigure, nil}, {opHello, nil}}},
		{name: "flight before server", steps: []lifeStep{{opConfigure, nil}, {opHello, nil}, {opFlight, lneto.ErrBadState}}},
		{name: "handle before hello", steps: []lifeStep{{opConfigure, nil}, {opHandleBad, lneto.ErrBadState}}},
		{name: "failed until reset", steps: []lifeStep{
			{opConfigure, nil}, {opHello, nil}, {opHandleBad, tlsraw.AlertUnexpectedMessage},
			{opHandleBad, lneto.ErrBadState}, {opHello, lneto.ErrBadState}, {opConfigure, lneto.ErrBadState},
			{opReset, nil}, {opHello, nil},
		}},
	}
	cfg := testConfig(nil)
	finished := []byte{byte(tlsraw.HandshakeTypeFinished), 0, 0, 0}
	buf := make([]byte, minWriteBuf)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var hs clientHandshake
			var rk recordKeys
			res := testResources()
			for i, step := range test.steps {
				var e tlsraw.Encoder
				e.Reset(buf, 0)
				var err error
				switch step.op {
				case opConfigure:
					err = hs.configure(&cfg, res)
				case opReset:
					hs.reset(&rk)
				case opHello:
					err = hs.writeHello(&e)
				case opHandleBad:
					err = hs.handle(&rk, finished, false)
				case opFlight:
					err = hs.writeFlight(&rk, &e)
				}
				if err != step.wantErr {
					t.Fatalf("step %d %v: want error %v, got %v", i, step.op, step.wantErr, err)
				}
				failed := err != nil && err != lneto.ErrBadState
				if (failed || step.op == opReset) && keyed(res) {
					t.Fatalf("step %d %v: key shares survived", i, step.op)
				} else if step.op == opReset && (rk.in.HasKeys() || rk.out.HasKeys()) {
					t.Fatalf("step %d %v: record keys survived", i, step.op)
				}
			}
		})
	}
}
