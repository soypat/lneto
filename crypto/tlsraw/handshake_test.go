package tlsraw

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"go/build"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/internal/rfc8448"
)

// TestHandshakeRFC8448 walks the Simple 1-RTT Handshake of RFC 8448 3, checking both peers' key material.
func TestHandshakeRFC8448(t *testing.T) {
	// side is one peer's key material; conn protects the records it sends.
	type side struct {
		ex     lcrypto.Exchanger
		share  [32]byte // x25519 key share its Exchanger generates, sent in its hello.
		hs, ap [32]byte // Handshake and application traffic secrets.
		key    [16]byte // Handshake traffic key.
		iv     [12]byte // Handshake traffic IV.
		conn   HalfConn
	}
	client := side{ex: rfc8448.NewX25519()}
	server := side{ex: rfc8448.NewX25519()}
	const paranoid = true
	var scratch, shared [32]byte

	// Client generates the key share it sends in its ClientHello.
	if _, err := client.ex.ClientGenerateRekey(client.share[:], bytes.NewReader(rfc8448.ClientPriv)); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(client.share[:], rfc8448.ClientPub) {
		t.Fatalf("client public key=%x, want %x", client.share, rfc8448.ClientPub)
	}

	// ClientHello.
	body := rfc8448.ClientHello[SizeHeaderHandshake:]
	var ch HelloClientMsg
	n, err := ch.Decode(body)
	if err != nil {
		t.Fatal(err)
	} else if n != len(body) {
		t.Fatalf("Decode consumed %d bytes, want %d", n, len(body))
	}
	var chShare []byte
	walkExtensions(t, ch.Extensions(), false, func(ef ExtensionFrame) {
		if ef.Type() != ExtKeyShare {
			return
		}
		for shares := ef.Data()[2:]; len(shares) > 0; {
			group, key, n, err := NextKeyShare(shares, false)
			if err != nil {
				t.Fatal(err)
			} else if group == GroupX25519 {
				chShare = key
			}
			shares = shares[n:]
		}
	})
	if !bytes.Equal(chShare, rfc8448.ClientPub) {
		t.Fatalf("ClientHello key share=%x, want %x", chShare, rfc8448.ClientPub)
	}

	// Server key exchange over the received share.
	if _, _, err := server.ex.ServerSharedRekey(server.share[:], shared[:], chShare, bytes.NewReader(rfc8448.ServerPriv)); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(server.share[:], rfc8448.ServerPub) {
		t.Fatalf("server public key=%x, want %x", server.share, rfc8448.ServerPub)
	} else if !bytes.Equal(shared[:], rfc8448.WantShared) {
		t.Fatalf("shared secret=%x, want %x", shared, rfc8448.WantShared)
	}

	// ServerHello.
	body = rfc8448.ServerHello[SizeHeaderHandshake:]
	var sh HelloServerMsg
	n, err = sh.Decode(body)
	if err != nil {
		t.Fatal(err)
	} else if n != len(body) {
		t.Fatalf("Decode consumed %d bytes, want %d", n, len(body))
	}
	if len(sh.SessionID()) != int(ch.SIDLen()) {
		t.Errorf("session ID echo len=%d, want %d", len(sh.SessionID()), ch.SIDLen())
	}
	if sh.CipherSuite() != SuiteAES128GCMSHA256 {
		t.Errorf("cipher suite=%#x, want %#x", sh.CipherSuite(), SuiteAES128GCMSHA256)
	}
	if sh.Compression() != 0 {
		t.Errorf("compression=%d, want 0", sh.Compression())
	}
	var shShare []byte
	var version uint16
	walkExtensions(t, sh.Extensions(), true, func(ef ExtensionFrame) {
		switch ef.Type() {
		case ExtKeyShare:
			group, key, _, err := NextKeyShare(ef.Data(), true)
			if err != nil {
				t.Fatal(err)
			} else if group != GroupX25519 {
				t.Fatalf("key share group=%#x, want x25519", group)
			}
			shShare = key
		case ExtSupportedVersions:
			version = binary.BigEndian.Uint16(ef.Data())
		}
	})
	if !bytes.Equal(shShare, rfc8448.ServerPub) {
		t.Fatalf("ServerHello key share=%x, want %x", shShare, rfc8448.ServerPub)
	}
	if version != VersionTLS13 {
		t.Errorf("selected version=%#x, want %#x", version, VersionTLS13)
	}

	// Client key exchange over the received share agrees with the server's.
	if _, err := client.ex.ClientShared(scratch[:], shShare); err != nil {
		t.Fatal(err)
	} else if scratch != shared {
		t.Fatalf("client shared secret=%x, want %x", scratch, shared)
	}

	// Key schedule, handshake stage.
	// We use bytes.Equal but should use subtle package for constant time comparisons to prevent timing attacks!
	var ks KeySchedule
	ks.Configure(rfc8448.NewSHA256(), rfc8448.NewSHA256(), paranoid)
	ks.AddMessage(rfc8448.ClientHello)
	ks.AddMessage(rfc8448.ServerHello)
	if ks.TranscriptHash(scratch[:]); !bytes.Equal(scratch[:], rfc8448.HelloHash) {
		t.Fatalf("transcript hash=%x, want %x", scratch, rfc8448.HelloHash)
	}
	ks.Handshake(client.hs[:], server.hs[:], shared[:])
	if secret := ks.secret[:ks.Size()]; !bytes.Equal(secret, rfc8448.HandshakeSecret) {
		t.Fatalf("handshake secret=%x, want %x", secret, rfc8448.HandshakeSecret)
	} else if !bytes.Equal(client.hs[:], rfc8448.ClientHSTraffic) {
		t.Fatalf("c hs traffic=%x, want %x", client.hs, rfc8448.ClientHSTraffic)
	} else if !bytes.Equal(server.hs[:], rfc8448.ServerHSTraffic) {
		t.Fatalf("s hs traffic=%x, want %x", server.hs, rfc8448.ServerHSTraffic)
	}
	ks.Keys(client.key[:], client.hs[:], &client.iv)
	ks.Keys(server.key[:], server.hs[:], &server.iv)
	if !bytes.Equal(client.key[:], rfc8448.ClientHSKey) || !bytes.Equal(client.iv[:], rfc8448.ClientHSIV) {
		t.Fatalf("client hs key=%x iv=%x, want %x %x", client.key, client.iv, rfc8448.ClientHSKey, rfc8448.ClientHSIV)
	} else if !bytes.Equal(server.key[:], rfc8448.ServerHSKey) || !bytes.Equal(server.iv[:], rfc8448.ServerHSIV) {
		t.Fatalf("server hs key=%x iv=%x, want %x %x", server.key, server.iv, rfc8448.ServerHSKey, rfc8448.ServerHSIV)
	}

	// Server Finished over EncryptedExtensions, Certificate and CertificateVerify.
	ks.AddMessage(rfc8448.EncryptedExtensions)
	ks.AddMessage(rfc8448.Certificate)
	ks.AddMessage(rfc8448.CertificateVerify)
	sFin := rfc8448.ServerFinished[SizeHeaderHandshake:]
	if ks.Finished(scratch[:], server.hs[:]); !bytes.Equal(scratch[:], sFin) {
		t.Fatalf("server finished=%x, want %x", scratch, sFin)
	}
	ks.AddMessage(rfc8448.ServerFinished)

	// Client Finished and master stage both cover the transcript up to server Finished.
	if ks.TranscriptHash(scratch[:]); !bytes.Equal(scratch[:], rfc8448.ServerFinHash) {
		t.Fatalf("transcript hash=%x, want %x", scratch, rfc8448.ServerFinHash)
	}
	if ks.Finished(scratch[:], client.hs[:]); !bytes.Equal(scratch[:], rfc8448.ClientVerify) {
		t.Fatalf("client finished=%x, want %x", scratch, rfc8448.ClientVerify)
	}
	ks.Master(client.ap[:], server.ap[:])
	if !bytes.Equal(client.ap[:], rfc8448.ClientAPTraffic) {
		t.Fatalf("c ap traffic=%x, want %x", client.ap, rfc8448.ClientAPTraffic)
	} else if !bytes.Equal(server.ap[:], rfc8448.ServerAPTraffic) {
		t.Fatalf("s ap traffic=%x, want %x", server.ap, rfc8448.ServerAPTraffic)
	}

	// Server seals its encrypted flight into a single record.
	if err := server.conn.SetAEAD(newGCM(t, server.key[:]), &server.iv); err != nil {
		t.Fatal(err)
	}
	flight := make([]byte, SizeHeaderRecord, MaxRecord)
	for _, msg := range [][]byte{rfc8448.EncryptedExtensions, rfc8448.Certificate, rfc8448.CertificateVerify, rfc8448.ServerFinished} {
		flight = append(flight, msg...)
	}
	rec, err := server.conn.Seal(flight, ContentTypeHandshake)
	if err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(rec, rfc8448.ServerRecord) {
		t.Fatalf("server record=%x, want %x", rec, rfc8448.ServerRecord)
	}

	// Server opens the client Finished record.
	if err := client.conn.SetAEAD(newGCM(t, client.key[:]), &client.iv); err != nil {
		t.Fatal(err)
	}
	rec = append(make([]byte, 0, len(rfc8448.ClientRecord)), rfc8448.ClientRecord...)
	content, ct, err := client.conn.Open(rec)
	if err != nil {
		t.Fatal(err)
	} else if ct != ContentTypeHandshake {
		t.Fatalf("content type=%d, want handshake", ct)
	} else if HandshakeType(content[0]) != HandshakeTypeFinished || !bytes.Equal(content[SizeHeaderHandshake:], rfc8448.ClientVerify) {
		t.Fatalf("client finished=%x, want verify_data %x", content, rfc8448.ClientVerify)
	}

	// TODO: application data records with application traffic keys.

	// Neither key schedule nor record protection allocate. Runs last: overwrites the key material above.
	allocs := testing.AllocsPerRun(10, func() {
		ks.Configure(ks.transcript, ks.mac, paranoid)
		ks.AddMessage(rfc8448.ClientHello)
		ks.AddMessage(rfc8448.ServerHello)
		ks.Handshake(client.hs[:], server.hs[:], shared[:])
		ks.Keys(server.key[:], server.hs[:], &server.iv)
		ks.Finished(scratch[:], server.hs[:])
		ks.Master(client.ap[:], server.ap[:])
		ks.Zeroize()
	})
	if allocs != 0 {
		t.Errorf("key schedule allocs=%v, want 0", allocs)
	}
	allocs = testing.AllocsPerRun(10, func() {
		server.conn.seq = 0
		flight = append(flight[:SizeHeaderRecord], content...)
		rec, _ := server.conn.Seal(flight, ContentTypeHandshake)
		server.conn.seq = 0
		server.conn.Open(rec)
	})
	if allocs != 0 {
		t.Errorf("record protection allocs=%v, want 0", allocs)
	}
}

// TestVerifyFinishedRFC8448 checks VerifyFinished accepts the RFC 8448 Finished
// messages only over their own transcript, secret and exact bytes.
func TestVerifyFinishedRFC8448(t *testing.T) {
	sFin := rfc8448.ServerFinished[SizeHeaderHandshake:]
	flipped := bytes.Clone(sFin)
	flipped[len(flipped)-1] ^= 1
	// Transcript after the hellos, up to and including the server Finished.
	msgs := [][]byte{rfc8448.EncryptedExtensions, rfc8448.Certificate, rfc8448.CertificateVerify, rfc8448.ServerFinished}
	tests := []struct {
		name   string
		nmsgs  int // Messages of msgs in the transcript.
		verify []byte
		client bool // Keyed by the client handshake traffic secret, else the server's.
		want   bool
	}{
		{name: "server", nmsgs: 3, verify: sFin, want: true},
		{name: "client", nmsgs: 4, verify: rfc8448.ClientVerify, client: true, want: true},
		{name: "flipped", nmsgs: 3, verify: flipped},
		{name: "truncated", nmsgs: 3, verify: sFin[:len(sFin)-1]},
		{name: "extended", nmsgs: 3, verify: append(bytes.Clone(sFin), 0)},
		{name: "empty", nmsgs: 3},
		{name: "other secret", nmsgs: 3, verify: sFin, client: true},
		{name: "other transcript", nmsgs: 4, verify: sFin},
	}
	var ks KeySchedule
	var cHS, sHS [32]byte
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ks.Configure(rfc8448.NewSHA256(), rfc8448.NewSHA256(), true); err != nil {
				t.Fatal(err)
			}
			ks.AddMessage(rfc8448.ClientHello)
			ks.AddMessage(rfc8448.ServerHello)
			ks.Handshake(cHS[:], sHS[:], rfc8448.WantShared)
			for _, msg := range msgs[:test.nmsgs] {
				ks.AddMessage(msg)
			}
			secret := sHS[:]
			if test.client {
				secret = cHS[:]
			}
			if got := ks.VerifyFinished(test.verify, secret); got != test.want {
				t.Errorf("want %v, got %v", test.want, got)
			}
			if allocs := testing.AllocsPerRun(10, func() { ks.VerifyFinished(test.verify, secret) }); allocs != 0 {
				t.Errorf("allocs=%v, want 0", allocs)
			}
		})
	}
}

// TestEncoderFinishedRFC8448 encodes the RFC 8448 Finished messages over their own transcript and secret.
func TestEncoderFinishedRFC8448(t *testing.T) {
	clientFinished := append([]byte{byte(HandshakeTypeFinished), 0, 0, byte(len(rfc8448.ClientVerify))}, rfc8448.ClientVerify...)
	// Transcript after the hellos, up to and including the server Finished.
	msgs := [][]byte{rfc8448.EncryptedExtensions, rfc8448.Certificate, rfc8448.CertificateVerify, rfc8448.ServerFinished}
	tests := []struct {
		name    string
		nmsgs   int  // Messages of msgs in the transcript.
		client  bool // Keyed by the client handshake traffic secret, else the server's.
		bufLen  int  // 0 for plenty.
		want    []byte
		wantErr error
	}{
		{name: "server", nmsgs: 3, want: rfc8448.ServerFinished},
		{name: "client", nmsgs: 4, client: true, want: clientFinished},
		{name: "short", nmsgs: 3, bufLen: len(rfc8448.ServerFinished) - 1, wantErr: lneto.ErrShortBuffer},
	}
	var ks KeySchedule
	var cHS, sHS [32]byte
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ks.Configure(rfc8448.NewSHA256(), rfc8448.NewSHA256(), true); err != nil {
				t.Fatal(err)
			}
			ks.AddMessage(rfc8448.ClientHello)
			ks.AddMessage(rfc8448.ServerHello)
			ks.Handshake(cHS[:], sHS[:], rfc8448.WantShared)
			for _, msg := range msgs[:test.nmsgs] {
				ks.AddMessage(msg)
			}
			secret := sHS[:]
			if test.client {
				secret = cHS[:]
			}
			buf := make([]byte, cmp.Or(test.bufLen, 64))
			var e Encoder
			e.Reset(buf, 0)
			msg := e.Finished(&ks, secret)
			if err := e.Err(); err != test.wantErr {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if !bytes.Equal(msg, test.want) {
				t.Errorf("want %x, got %x", test.want, msg)
			}
		})
	}
}

// TestCertificateVerifyContentRFC8448 checks the RFC 8448 server's RSA-PSS
// CertificateVerify signature over the content built for its role and transcript only.
func TestCertificateVerifyContentRFC8448(t *testing.T) {
	cert, _, _, err := NextCertificateEntry(rfc8448CertificateList(t))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("leaf key is %T, want RSA", leaf.PublicKey)
	}
	scheme, sig, err := DecodeCertificateVerify(rfc8448.CertificateVerify[SizeHeaderHandshake:])
	if err != nil {
		t.Fatal(err)
	} else if SignatureScheme(scheme) != SigRSAPSSRSAESHA256 {
		t.Fatalf("scheme %#x, want rsa_pss_rsae_sha256", scheme)
	}
	// Transcript before the CertificateVerify.
	msgs := [][]byte{rfc8448.ClientHello, rfc8448.ServerHello, rfc8448.EncryptedExtensions, rfc8448.Certificate}
	tests := []struct {
		name         string
		nmsgs        int // Messages of msgs hashed.
		sentByServer bool
		want         bool
	}{
		{name: "server", nmsgs: 4, sentByServer: true, want: true},
		{name: "client context", nmsgs: 4},
		{name: "other transcript", nmsgs: 3, sentByServer: true},
	}
	dst := make([]byte, SizeCVContentPrefix+sha256.Size+8)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := sha256.New()
			for _, msg := range msgs[:test.nmsgs] {
				h.Write(msg)
			}
			hash := h.Sum(nil)
			content := CertificateVerifyContent(dst, test.sentByServer, hash)
			if len(content) != SizeCVContentPrefix+len(hash) || &content[0] != &dst[0] {
				t.Fatalf("content is %d bytes, want a %d byte view of dst", len(content), SizeCVContentPrefix+len(hash))
			}
			digest := sha256.Sum256(content)
			err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			if got := err == nil; got != test.want {
				t.Errorf("signature verifies=%v, want %v (%v)", got, test.want, err)
			}
		})
	}
}

// walkExtensions validates each extension in exts and passes it to fn.
func walkExtensions(t *testing.T, exts []byte, sentByServer bool, fn func(ExtensionFrame)) {
	t.Helper()
	var vld lneto.Validator
	for len(exts) > 0 {
		ef, err := NewExtensionFrame(exts)
		if err != nil {
			t.Fatal(err)
		}
		ef.ValidateType(&vld, sentByServer)
		if err := vld.ErrPop(); err != nil {
			t.Fatalf("extension %d: %v", ef.Type(), err)
		}
		fn(ef)
		exts = exts[len(ef.RawData()):]
	}
}

// newGCM returns a record cipher keyed with key, the AES-128-GCM of the RFC 8448
// trace. tlsraw itself never constructs cipher state; the caller owns it.
func newGCM(t *testing.T, key []byte) lcrypto.AEADCipher {
	t.Helper()
	aead := rfc8448.NewAES128GCM()
	if err := aead.Rekey(key); err != nil {
		t.Fatal(err)
	}
	return aead
}

// TestNoCryptoImports guards against linking Go's crypto packages
// Importing crypto/sha256 or crypto/cipher
// runs the FIPS 140 self-test registrations in their init functions, which
// TinyGo is unable to eliminate: tens of kB of SHA-3, AES and GCM.
func TestNoCryptoImports(t *testing.T) {
	// Name the gc compiler: go/build rejects tinygo, and only the imports are read.
	ctxt := build.Default
	ctxt.Compiler = "gc"
	pkg, err := ctxt.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range pkg.Imports {
		if imp == "crypto" || strings.HasPrefix(imp, "crypto/") {
			t.Errorf("tlsraw must not import %q; take the primitive from the caller instead", imp)
		}
	}
}
