package tlsauto

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
	"io"
	"slices"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/rfc8448"
	"github.com/soypat/lneto/crypto/tlsraw"
)

const (
	suiteAES128    = uint16(tlsraw.SuiteAES128GCMSHA256)
	suiteAES256    = uint16(tlsraw.SuiteAES256GCMSHA384)
	groupX25519    = uint16(tlsraw.GroupX25519)
	schemeEd25519  = uint16(tlsraw.SigEd25519)
	testServerName = "server.test"
)

var errBadSig = errors.New("test: bad signature")

// side names the sender of a message.
type side uint8

const (
	byClient side = iota + 1
	byServer
)

type handshakeTest struct {
	name         string
	suite, group uint16               // Negotiated by the server; 0 for the server's first.
	saySuite     uint16               // Suite ServerHello claims to the client; 0 tells the truth.
	sayGroup     uint16               // Group ServerHello claims to the client; 0 tells the truth.
	mutual       bool                 // Server requests client authentication.
	clientCred   bool                 // Client holds a credential; else it sends an empty Certificate.
	tamper       tlsraw.HandshakeType // Its sender flips one byte of this message; 0 for none.
	tamperBy     side
	tamperAt     int           // Body offset of the flipped byte, from the end when negative.
	clientCfg    func(*Config) // Mutates the client's testConfig; nil keeps it.
	wantErr      error         // First error of the handshake, nil for a full handshake.
}

// TestHandshakeCommon runs handshakeCommon as client and as server against each other,
// standing in for the hellos, so both roles are checked by one table. Both sides reuse their
// ConnResources across rows: a row passes only if reset recovers the instances from the row
// before, however that row ended.
func TestHandshakeCommon(t *testing.T) {
	const (
		ch       = tlsraw.HandshakeTypeClientHello
		sh       = tlsraw.HandshakeTypeServerHello
		cert     = tlsraw.HandshakeTypeCertificate
		cv       = tlsraw.HandshakeTypeCertificateVerify
		finished = tlsraw.HandshakeTypeFinished
	)
	tests := []handshakeTest{
		{name: "sha256"},
		{name: "sha384", suite: suiteAES256},
		{name: "mutual", mutual: true, clientCred: true},
		{name: "mutual sha384", suite: suiteAES256, mutual: true, clientCred: true},
		// RFC 8446 4.4.2.4: a server requiring client authentication answers an empty Certificate so.
		{name: "mutual without credential", mutual: true, wantErr: tlsraw.AlertCertificateRequired},
		{name: "suite not offered", saySuite: uint16(tlsraw.SuiteChaCha20Poly1305SHA256), wantErr: tlsraw.AlertIllegalParameter},
		{name: "suite switched", saySuite: suiteAES256, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "group not offered", sayGroup: uint16(tlsraw.GroupSECP256R1), wantErr: tlsraw.AlertIllegalParameter},
		{name: "ClientHello", tamper: ch, tamperBy: byClient, tamperAt: -1, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "ServerHello", tamper: sh, tamperBy: byServer, wantErr: tlsraw.AlertBadRecordMAC},
		{name: "server Certificate context", tamper: cert, tamperBy: byServer, wantErr: tlsraw.AlertDecodeError},
		{name: "server leaf", tamper: cert, tamperBy: byServer, tamperAt: -3, wantErr: errBadSig},
		{name: "server scheme", tamper: cv, tamperBy: byServer, wantErr: tlsraw.AlertIllegalParameter},
		{name: "server signature", tamper: cv, tamperBy: byServer, tamperAt: -1, wantErr: errBadSig},
		{name: "server Finished", tamper: finished, tamperBy: byServer, tamperAt: -1, wantErr: tlsraw.AlertDecryptError},
		{name: "client Finished", tamper: finished, tamperBy: byClient, tamperAt: -1, wantErr: tlsraw.AlertDecryptError},
		{name: "client leaf", mutual: true, clientCred: true, tamper: cert, tamperBy: byClient, tamperAt: -3, wantErr: errBadSig},
		{name: "client signature", mutual: true, clientCred: true, tamper: cv, tamperBy: byClient, tamperAt: -1, wantErr: errBadSig},
		// Verifier checks ExpectName, never SNI.
		{name: "SNI omitted", clientCfg: func(cfg *Config) { cfg.SendServerName = "" }},
		{name: "SNI differs from ExpectName", clientCfg: func(cfg *Config) { cfg.SendServerName = "alias.test" }},
		{name: "ExpectName differs from leaf", clientCfg: func(cfg *Config) { cfg.ExpectName = "other.test" }, wantErr: errBadSig},
		// A Verifier's fatal alert is sent as is; a non-fatal one sends bad_certificate and is not reported.
		{name: "Verifier alert", clientCfg: func(cfg *Config) { cfg.Verifier = alertVerifier(tlsraw.AlertDecryptError) }, wantErr: tlsraw.AlertDecryptError},
		{name: "Verifier close_notify", clientCfg: func(cfg *Config) { cfg.Verifier = alertVerifier(tlsraw.AlertCloseNotify) }, wantErr: tlsraw.AlertBadCertificate},
	}
	cres, sres := testResources(), testResources()
	baseCfg, scfg := testConfig(nil), testServerConfig(newTestCred(t, 's'))
	clientCred := newTestCred(t, 'c')
	var client, server handshakeCommon
	var crk, srk recordKeys
	buf := make([]byte, 4096)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ccfg := baseCfg
			if test.clientCred {
				ccfg.Credential = clientCred
			}
			if test.clientCfg != nil {
				test.clientCfg(&ccfg)
			}
			if err := client.configure(&ccfg, cres, true); err != nil {
				t.Fatal("client configure:", err)
			} else if err = server.configure(&scfg, sres, false); err != nil {
				t.Fatal("server configure:", err)
			}
			client.reset(&crk)
			server.reset(&srk)
			if err := test.run(buf, &client, &server, &crk, &srk, cres, sres); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
			client.reset(&crk)
			server.reset(&srk)
			for _, hc := range []*tlsraw.HalfConn{&crk.in, &crk.out, &srk.in, &srk.out} {
				if hc.HasKeys() {
					t.Error("record keys survived reset")
				}
			}
			if keyed(cres) || keyed(sres) {
				t.Error("key shares survived reset")
			}
		})
	}
}

// TestCheckExtDuplicates feeds one extension block to checkExt: every extension but the
// last must pass, the last fails with wantErr. RFC 8446 4.2 forbids repeated types.
func TestCheckExtDuplicates(t *testing.T) {
	const (
		rsl   = uint16(tlsraw.ExtRecordSizeLimit)
		alps  = uint16(tlsraw.ExtApplicationSettings)
		ech   = uint16(tlsraw.ExtEncryptedClientHello)
		reneg = uint16(tlsraw.ExtRenegotiationInfo)
	)
	grease := func(i int) uint16 { return uint16(i<<12 | 0x0a0a) }
	greases := func(n int) (types []uint16) {
		for i := range n {
			types = append(types, grease(i))
		}
		return types
	}
	tests := []struct {
		name    string
		types   []uint16 // Extension block, empty extension_data each.
		wantErr error
	}{
		{name: "distinct", types: []uint16{grease(0), rsl, alps, ech, reneg, grease(1)}},
		{name: "maxHighExt high types", types: greases(maxHighExt)},
		{name: "repeated low", types: []uint16{rsl, grease(0), rsl}, wantErr: tlsraw.AlertIllegalParameter},
		{name: "repeated GREASE", types: []uint16{grease(0), rsl, grease(0)}, wantErr: tlsraw.AlertIllegalParameter},
		{name: "repeated renegotiation_info", types: []uint16{reneg, ech, reneg}, wantErr: tlsraw.AlertIllegalParameter},
		{name: "past maxHighExt high types", types: greases(maxHighExt + 1), wantErr: tlsraw.AlertIllegalParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var vld lneto.Validator
			var seen extSeen
			for i, typ := range tc.types {
				ef, err := tlsraw.NewExtensionFrame([]byte{byte(typ >> 8), byte(typ), 0, 0})
				if err != nil {
					t.Fatal(err)
				}
				alert, side := checkExt(ef, &vld, false, &seen)
				err = side.error(alert, nil)
				if i < len(tc.types)-1 && err != nil {
					t.Fatalf("extension %d (%d): %v", i, typ, err)
				} else if i == len(tc.types)-1 && err != tc.wantErr {
					t.Fatalf("last extension (%d): got %v want %v", typ, err, tc.wantErr)
				}
			}
		})
	}
}

// TestHandshakeCommonConfigure breaks one thing of a valid Config and ConnResources per row:
// configure must refuse what a handshake could not run on safely, so the baseline passing
// pins each row's error on its own mutation.
func TestHandshakeCommonConfigure(t *testing.T) {
	type res = ConnResources
	tests := []struct {
		name    string
		server  bool                                  // Configures a server from testServerConfig, else a client from testConfig.
		mutate  func(cfg *Config, res *ConnResources) // nil for the valid baseline.
		wantErr error
	}{
		{name: "baseline"},
		{name: "server baseline", server: true},
		// Suites.
		{name: "AEAD aliased", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].AEAD[1] = r.Suites[0].AEAD[0] }},
		{name: "Hash aliased", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash[1] = r.Suites[0].Hash[0] }},
		{name: "uncomparable instances", mutate: func(_ *Config, r *res) {
			s := &r.Suites[0]
			s.AEAD = [2]AEADCipher{uncomparableAEAD{AEADCipher: s.AEAD[0]}, uncomparableAEAD{AEADCipher: s.AEAD[1]}}
			s.Hash = [2]hash.Hash{uncomparableHash{Hash: s.Hash[0]}, uncomparableHash{Hash: s.Hash[1]}}
			x25519 := r.KeyExchanges[0]
			x25519.Exchanger = uncomparableExchanger{Exchanger: x25519.Exchanger}
			x448 := x25519
			x448.ID = uint16(tlsraw.GroupX448)
			x448.Exchanger = uncomparableExchanger{Exchanger: rfc8448.NewX25519()}
			r.KeyExchanges = []KeyExchange{x25519, x448}
		}},
		{name: "uncomparable AEAD aliased", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) {
			s := &r.Suites[0]
			s.AEAD = [2]AEADCipher{uncomparableAEAD{AEADCipher: s.AEAD[0]}, uncomparableAEAD{AEADCipher: s.AEAD[0]}}
		}},
		{name: "uncomparable Hash aliased", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) {
			s := &r.Suites[0]
			s.Hash = [2]hash.Hash{uncomparableHash{Hash: s.Hash[0]}, uncomparableHash{Hash: s.Hash[0]}}
		}},
		{name: "nil AEAD", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].AEAD[1] = nil }},
		{name: "nil Hash", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash[0] = nil }},
		{name: "Hash too large", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash = [2]hash.Hash{sha512.New(), sha512.New()} }},
		{name: "Hash sizes differ", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash[1] = sha512.New384() }},
		// Pairs alike in size but not in algorithm would fail only once the ServerHello picks their suite.
		{name: "Hash block sizes differ", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash[1] = sha512.New512_256() }},
		{name: "Hash algorithms differ", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash[1] = newSaltedHash() }},
		{name: "AEAD algorithms differ", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[1].AEAD[1] = &skewedGCM{nonce: 12} }},
		{name: "AEAD nonce sizes differ", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].AEAD[1] = &skewedGCM{nonce: 24} }},
		{name: "KeyLen zero", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].KeyLen = 0 }},
		{name: "KeyLen too long", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[1].KeyLen = maxKeyLen + 1 }},
		{name: "KeyLen rejected by AEAD", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].KeyLen = 20 }},
		// The key schedule takes no hash under 32 bytes: refused here rather than mid-handshake.
		{name: "Hash too small", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].Hash = [2]hash.Hash{sha1.New(), sha1.New()} }},
		{name: "zero suite ID", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[0].ID = 0 }},
		{name: "duplicate suite ID", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites[1].ID = r.Suites[0].ID }},
		{name: "no suites", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.Suites = nil }},
		{name: "too many suites", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) {
			for len(r.Suites) <= maxSuites {
				s := r.Suites[0]
				s.ID = uint16(0x1300 + len(r.Suites) + 1)
				r.Suites = append(r.Suites, s)
			}
		}},
		// KeyExchanges.
		{name: "zero group ID", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges[0].ID = 0 }},
		{name: "duplicate group ID", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) {
			g := r.KeyExchanges[0]
			g.Exchanger = rfc8448.NewX25519()
			r.KeyExchanges = append(r.KeyExchanges, g)
		}},
		{name: "nil Exchanger", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges[0].Exchanger = nil }},
		{name: "SharedLen too long", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges[0].SharedLen = maxShared + 1 }},
		{name: "ClientShareLen zero", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges[0].ClientShareLen = 0 }},
		{name: "ServerShareLen zero", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges[0].ServerShareLen = 0 }},
		{name: "no key exchanges", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.KeyExchanges = nil }},
		// Buffers.
		{name: "short HandshakeBuf", wantErr: lneto.ErrInvalidConfig, mutate: func(_ *Config, r *res) { r.HandshakeBuf = r.HandshakeBuf[:minHandshakeBuf-1] }},
		// Config.
		{name: "nil Entropy", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.Entropy = nil }},
		{name: "nil Verifier", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.Verifier = nil }},
		{name: "no Schemes", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.Schemes = nil }},
		{name: "too many Schemes", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.Schemes = make([]uint16, maxOfferedScheme+1) }},
		{name: "ALPN too long", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.ALPN = string(make([]byte, 256)) }},
		{name: "SendServerName too long", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = string(make([]byte, 256)) }},
		{name: "SendServerName IPv4", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "10.0.0.1" }},
		{name: "SendServerName IPv6", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "fe80::1" }},
		{name: "SendServerName IPv6 zone", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "fe80::1%eth0" }},
		{name: "SendServerName empty", mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "" }},
		// RFC 6066 3: a DNS host name. A Verifier on crypto/x509 reads "[::1]" as an address, so it is never sent as one.
		{name: "SendServerName bracketed IPv6", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "[::1]" }},
		{name: "SendServerName trailing dot", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "server.test." }},
		{name: "SendServerName leading dot", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = ".test" }},
		{name: "SendServerName empty label", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "a..test" }},
		{name: "SendServerName space", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "server test" }},
		{name: "SendServerName numeric last label", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "host.123" }},
		{name: "SendServerName label too long", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) {
			cfg.SendServerName = string(bytes.Repeat([]byte{'a'}, 64)) + ".test"
		}},
		{name: "SendServerName label at limit", mutate: func(cfg *Config, _ *res) { cfg.SendServerName = string(bytes.Repeat([]byte{'a'}, 63)) + ".test" }},
		{name: "SendServerName underscore and hyphen", mutate: func(cfg *Config, _ *res) { cfg.SendServerName = "my_service-1.test" }},
		{name: "ExpectName empty", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.ExpectName = "" }},
		{name: "ExpectName too long", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.ExpectName = string(make([]byte, 256)) }},
		{name: "ExpectName IP without SNI", mutate: func(cfg *Config, _ *res) { cfg.SendServerName, cfg.ExpectName = "", "10.0.0.1" }},
		// A server neither sends SNI nor checks the client's name: its Verifier holds any identity it expects.
		{name: "server SendServerName", server: true, wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.SendServerName = testServerName }},
		{name: "server ExpectName", server: true, wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.ExpectName = testServerName }},
		{name: "MaxRecord negative", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.MaxRecord = -1 }},
		{name: "MaxRecord too small", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.MaxRecord = 511 }},
		{name: "MaxRecord too large", wantErr: lneto.ErrInvalidConfig, mutate: func(cfg *Config, _ *res) { cfg.MaxRecord = tlsraw.MaxPlaintext + 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, res := testConfig(nil), testResources()
			if test.server {
				cfg = testServerConfig(nil)
			}
			if test.mutate != nil {
				test.mutate(&cfg, &res)
			}
			var common handshakeCommon
			if err := common.configure(&cfg, res, !test.server); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
		})
	}
}

// TestConfigValidateAllocs checks validate runs heap free on a client Config that sends SNI.
func TestConfigValidateAllocs(t *testing.T) {
	cfg := testConfig(nil)
	var err error
	allocs := testing.AllocsPerRun(10, func() { err = cfg.validate(true) })
	if err != nil {
		t.Fatal(err)
	} else if allocs != 0 {
		t.Errorf("validate allocates %v times, want 0", allocs)
	}
}

// run has client and server handshake with each other and returns the first error either sees.
func (test *handshakeTest) run(buf []byte, client, server *handshakeCommon, crk, srk *recordKeys, cres, sres ConnResources) error {
	suite := cmp.Or(test.suite, sres.Suites[0].ID)
	group := cmp.Or(test.group, sres.KeyExchanges[0].ID)
	// ClientHello.
	if err := sendSignatureAlgorithms(buf, client, server, false); err != nil {
		return err
	}
	cx := &cres.KeyExchanges[0]
	cshare := make([]byte, cx.ClientShareLen)
	if _, err := cx.Exchanger.ClientGenerateRekey(cshare, rand.Reader); err != nil {
		return err
	}
	// ServerHello.
	sshare := make([]byte, 64)
	if err := server.asError(server.useSuite(suite)); err != nil {
		return err
	}
	n, alert, side := server.serverShared(group, sshare, cshare)
	if err := server.asError(alert, side); err != nil {
		return err
	} else if err = client.asError(client.useSuite(cmp.Or(test.saySuite, suite))); err != nil {
		return err
	} else if err = client.asError(client.clientShared(cmp.Or(test.sayGroup, group), sshare[:n])); err != nil {
		return err
	}
	clientHello, serverHello := testHello(tlsraw.HandshakeTypeClientHello), testHello(tlsraw.HandshakeTypeServerHello)
	if err := server.asError(server.handshakeKeys(srk, test.tampered(byClient, clientHello), serverHello)); err != nil {
		return err
	} else if err = client.asError(client.handshakeKeys(crk, clientHello, test.tampered(byServer, serverHello))); err != nil {
		return err
	} else if keyed(cres) || keyed(sres) {
		return errors.New("key shares survived handshakeKeys")
	}
	if test.mutual { // CertificateRequest.
		if err := sendSignatureAlgorithms(buf, server, client, true); err != nil {
			return err
		}
	}
	if err := test.flight(buf, byServer, server, client, srk, crk, true); err != nil {
		return err
	}
	server.deriveMaster()
	client.deriveMaster()
	if err := server.asError(server.installOwnApp(srk)); err != nil {
		return err
	} else if err = client.asError(client.installPeerApp(crk)); err != nil {
		return err
	} else if err = test.flight(buf, byClient, client, server, crk, srk, test.mutual); err != nil {
		return err
	} else if err = client.asError(client.installOwnApp(crk)); err != nil {
		return err
	} else if err = server.asError(server.installPeerApp(srk)); err != nil {
		return err
	}
	// Application records flow both ways once the handshake is wiped.
	client.wipeHandshake()
	server.wipeHandshake()
	if err := sealOpen(buf, &srk.out, &crk.in); err != nil {
		return err
	}
	return sealOpen(buf, &crk.out, &srk.in)
}

// flight has from send Certificate and CertificateVerify when auth, then Finished, in one
// record sealed with fromRK.out, and to open it with toRK.in and read each message.
func (test *handshakeTest) flight(buf []byte, by side, from, to *handshakeCommon, fromRK, toRK *recordKeys, auth bool) error {
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	start := e.Len()
	if auth {
		// Without a usable credential RFC 8446 4.4.2 has the client send an empty Certificate.
		scheme := from.ownScheme()
		if err := from.asError(from.writeCertificate(&e, nil, scheme != 0)); err != nil {
			return err
		} else if scheme != 0 {
			if err = from.asError(from.writeCertificateVerify(&e, scheme)); err != nil {
				return err
			}
		}
	}
	from.writeFinished(&e)
	if err := e.Err(); err != nil {
		return err
	}
	for msgs := buf[start:e.Len()]; len(msgs) > 0; {
		test.flip(by, nextMessage(&msgs))
	}
	e.SealRecord(&fromRK.out, rec, tlsraw.ContentTypeHandshake)
	if err := e.Err(); err != nil {
		return err
	}
	content, ct, err := toRK.in.Open(buf[:e.Len()])
	if err != nil || ct != tlsraw.ContentTypeHandshake {
		return tlsraw.AlertBadRecordMAC
	}
	for len(content) > 0 {
		msg := nextMessage(&content)
		switch tlsraw.HandshakeType(msg[0]) {
		case tlsraw.HandshakeTypeCertificate:
			err = to.asError(to.readCertificate(msg))
		case tlsraw.HandshakeTypeCertificateVerify:
			err = to.asError(to.readCertificateVerify(msg))
		case tlsraw.HandshakeTypeFinished:
			err = to.asError(to.readFinished(msg))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// flip inverts byte tamperAt of msg's body when msg is the one its sender tampers with.
func (test *handshakeTest) flip(by side, msg []byte) {
	if by != test.tamperBy || tlsraw.HandshakeType(msg[0]) != test.tamper {
		return
	}
	body := msg[tlsraw.SizeHeaderHandshake:]
	i := test.tamperAt
	if i < 0 {
		i += len(body)
	}
	body[i] ^= 0xff
}

// tampered returns a copy of msg as its receiver sees it.
func (test *handshakeTest) tampered(by side, msg []byte) []byte {
	msg = bytes.Clone(msg)
	test.flip(by, msg)
	return msg
}

// sendSignatureAlgorithms has from encode signature_algorithms, which to checks and reads.
func sendSignatureAlgorithms(buf []byte, from, to *handshakeCommon, sentByServer bool) error {
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	from.writeSignatureAlgorithms(&e)
	if err := e.Err(); err != nil {
		return err
	}
	ef, err := tlsraw.NewExtensionFrame(buf[:e.Len()])
	if err != nil {
		return err
	}
	var vld lneto.Validator
	var seen extSeen
	if alert, side := checkExt(ef, &vld, sentByServer, &seen); side != SideOK {
		return side.error(alert, nil)
	}
	return to.asError(to.readSignatureAlgorithms(ef.Data()))
}

// sealOpen checks a record sealed with out opens with in.
func sealOpen(buf []byte, out, in *tlsraw.HalfConn) error {
	const payload = "ping"
	var e tlsraw.Encoder
	e.Reset(buf, 0)
	rec := e.StartRecord(tlsraw.ContentTypeApplicationData)
	e.Bytes([]byte(payload))
	e.SealRecord(out, rec, tlsraw.ContentTypeApplicationData)
	if err := e.Err(); err != nil {
		return err
	}
	content, ct, err := in.Open(buf[:e.Len()])
	if err != nil || ct != tlsraw.ContentTypeApplicationData || string(content) != payload {
		return tlsraw.AlertBadRecordMAC
	}
	return nil
}

// nextMessage pops the handshake message at the start of *msgs.
func nextMessage(msgs *[]byte) []byte {
	hdr := *msgs
	n := tlsraw.SizeHeaderHandshake + (int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3]))
	msg := (*msgs)[:n]
	*msgs = (*msgs)[n:]
	return msg
}

// testHello stands in for a hello: random bytes under a handshake header of typ.
func testHello(typ tlsraw.HandshakeType) []byte {
	msg := make([]byte, tlsraw.SizeHeaderHandshake+tlsraw.SizeHelloRandom)
	msg[0], msg[3] = byte(typ), tlsraw.SizeHelloRandom
	rand.Read(msg[tlsraw.SizeHeaderHandshake:])
	return msg
}

// keyed reports whether an Exchanger of res still holds a private key.
func keyed(res ConnResources) bool {
	var shared [maxShared]byte
	basepoint := [32]byte{9}
	for _, g := range res.KeyExchanges {
		if _, err := g.Exchanger.ClientShared(shared[:], basepoint[:]); err != lneto.ErrBadState {
			return true
		}
	}
	return false
}

// testResources holds two suites sharing one AEAD pair, as one ConnResources may, and X25519.
func testResources() ConnResources {
	aeads := [2]AEADCipher{new(testGCM), new(testGCM)}
	return ConnResources{
		Suites: []Suite{
			{ID: suiteAES128, KeyLen: 16, AEAD: aeads, Hash: [2]hash.Hash{sha256.New(), sha256.New()}},
			{ID: suiteAES256, KeyLen: 32, AEAD: aeads, Hash: [2]hash.Hash{sha512.New384(), sha512.New384()}},
		},
		KeyExchanges: []KeyExchange{
			{ID: groupX25519, ClientShareLen: 32, ServerShareLen: 32, SharedLen: 32, Exchanger: rfc8448.NewX25519()},
		},
		HandshakeBuf: make([]byte, 4096),
	}
}

func testConfig(cred Credential) Config {
	return Config{
		Entropy:        rand.Read,
		Schemes:        []uint16{schemeEd25519},
		Credential:     cred,
		Verifier:       testVerifier{},
		SendServerName: testServerName,
		ExpectName:     testServerName,
	}
}

// testServerConfig is testConfig for the server role, which neither sends nor expects a name.
func testServerConfig(cred Credential) Config {
	cfg := testConfig(cred)
	cfg.SendServerName, cfg.ExpectName = "", ""
	return cfg
}

// testCred is an Ed25519 credential whose certificate is its role byte and public key, then any
// padding. Its chain repeats the certificate n times.
type testCred struct {
	cert []byte
	key  ed25519.PrivateKey
	n    int // Certificates in the chain; 0 for one.
}

func newTestCred(t *testing.T, role byte) *testCred {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testCred{cert: append([]byte{role}, pub...), key: key}
}

func (c *testCred) NumCerts() int                  { return max(1, c.n) }
func (c *testCred) CertView(i int) ([]byte, error) { return c.cert, nil }

func (c *testCred) Cert(dst []byte, i int) (int, error) {
	if len(dst) < len(c.cert) {
		return len(c.cert), io.ErrShortBuffer
	}
	return copy(dst, c.cert), nil
}

func (c *testCred) Scheme(offered []uint16) uint16 {
	if slices.Contains(offered, schemeEd25519) {
		return schemeEd25519
	}
	return 0
}

func (c *testCred) Sign(sig, msg []byte, scheme uint16) (int, error) {
	if len(sig) < ed25519.SignatureSize {
		return 0, io.ErrShortBuffer
	}
	return copy(sig, ed25519.Sign(c.key, msg)), nil
}

// testVerifier accepts a testCred chain of the peer's role, signing the CertificateVerify
// context of that role, when the client checks the server's name.
type testVerifier struct{}

func (testVerifier) VerifyPeer(chain CertChain, scheme uint16, peerIsServer bool, expectName, msg, sig []byte) error {
	role, name := byte('c'), ""
	if peerIsServer {
		role, name = 's', testServerName
	}
	var prefix [tlsraw.SizeCVContentPrefix]byte
	leaf, err := chain.CertView(0)
	if err != nil || scheme != schemeEd25519 || string(expectName) != name ||
		!bytes.HasPrefix(msg, tlsraw.CertificateVerifyContent(prefix[:], peerIsServer, nil)) ||
		len(leaf) < 1+ed25519.PublicKeySize || leaf[0] != role || !ed25519.Verify(leaf[1:1+ed25519.PublicKeySize], msg, sig) {
		return errBadSig
	}
	for i := 1; i < chain.NumCerts(); i++ { // testCred chains repeat the leaf.
		if cert, err := chain.CertView(i); err != nil || !bytes.Equal(cert, leaf) {
			return errBadSig
		}
	}
	return nil
}

// alertVerifier rejects every peer with its alert.
type alertVerifier tlsraw.AlertDescription

func (v alertVerifier) VerifyPeer(CertChain, uint16, bool, []byte, []byte, []byte) error {
	return tlsraw.AlertDescription(v)
}

// Value types holding a slice, which == panics on: instances need not be comparable.
type (
	uncomparableAEAD struct {
		AEADCipher
		_ []byte
	}
	uncomparableHash struct {
		hash.Hash
		_ []byte
	}
	uncomparableExchanger struct {
		Exchanger
		_ []byte
	}
)

// testGCM is AES-GCM keyed by Rekey. NonceSize and Overhead answer unkeyed since
// HalfConn.SetAEAD asks before Rekey.
type testGCM struct{ aead cipher.AEAD }

func (g *testGCM) NonceSize() int { return 12 }
func (g *testGCM) Overhead() int  { return 16 }
func (g *testGCM) Zeroize()       { g.aead = nil }

func (g *testGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return g.aead.Seal(dst, nonce, plaintext, additionalData)
}

func (g *testGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return g.aead.Open(dst, nonce, ciphertext, additionalData)
}

func (g *testGCM) Rekey(key []byte) error {
	block, err := aes.NewCipher(key)
	if err == nil {
		g.aead, err = cipher.NewGCM(block)
	}
	return err
}

// skewedGCM is AES-GCM under the complement of its key with nonce byte nonces: shaped
// like testGCM but another algorithm, as ChaCha20-Poly1305 is to AES-256-GCM.
type skewedGCM struct {
	testGCM
	nonce int
}

func (g *skewedGCM) NonceSize() int { return g.nonce }

func (g *skewedGCM) Rekey(key []byte) error {
	var skewed [32]byte
	for i := range key {
		skewed[i] = ^key[i]
	}
	block, err := aes.NewCipher(skewed[:len(key)])
	if err == nil {
		g.aead, err = cipher.NewGCMWithNonceSize(block, g.nonce)
	}
	return err
}

// saltedHash is SHA-256 of 0x00 and the input: SHA-256's sizes but another algorithm, as BLAKE2s-256 is.
type saltedHash struct{ hash.Hash }

func newSaltedHash() hash.Hash {
	h := saltedHash{Hash: sha256.New()}
	h.Reset()
	return h
}

func (h saltedHash) Reset() {
	h.Hash.Reset()
	h.Hash.Write([]byte{0})
}
