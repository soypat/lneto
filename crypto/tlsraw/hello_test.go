package tlsraw

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/internal/rfc8448"
)

// extCase is one extension_data blob with the outcome expected of it in each
// direction. Both directions live in the same row because most of what
// ValidateType enforces is the asymmetry between them: a client offers a list
// where a server names the single thing it picked.
type extCase struct {
	name   string
	exts   []ExtensionType // types sharing one ValidateType branch.
	data   []byte          // extension_data; the 4-byte header is synthesized.
	client error           // wanted error when sent by a client, nil when valid.
	server error           // wanted error when sent by a server.
}

var key32 = make([]byte, 32) // A key share of the x25519 size; contents unread.

var extCases = []extCase{
	// application_layer_protocol_negotiation, RFC 7301 3.1.
	{
		name:   "alpn one name",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(name("h2")),
		client: nil,
		server: nil, // The single name fills the list.
	}, {
		name:   "alpn two names",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(name("h2"), name("http")),
		client: nil,                         // A client offers a list.
		server: lneto.ErrInvalidLengthField, // A server selects one, RFC 7301 3.2.
	}, {
		name:   "alpn zero length name",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(name("")),
		client: lneto.ErrTruncatedFrame, // Too short to hold any valid list.
		server: lneto.ErrTruncatedFrame,
	}, {
		name:   "alpn zero length name then name",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(name(""), name("h2")),
		client: lneto.ErrInvalidLengthField, // A walk could not advance past it.
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "alpn list length too long",
		exts:   []ExtensionType{ExtALPN},
		data:   setLen16(vec16(name("h2")), +1),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrTruncatedFrame,
	}, {
		name:   "alpn list length too short",
		exts:   []ExtensionType{ExtALPN},
		data:   setLen16(vec16(name("h2")), -1),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "alpn empty list",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrTruncatedFrame,
	}, {
		name:   "alpn name overruns list",
		exts:   []ExtensionType{ExtALPN},
		data:   vec16(name("h2"), b(0x05)), // Last name claims 5 bytes, none follow.
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrInvalidLengthField,
	},

	// server_name, RFC 6066 3. A server acknowledges with empty extension_data.
	{
		name:   "sni one host",
		exts:   []ExtensionType{ExtServerName},
		data:   sni("example.com"),
		client: nil,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "sni empty",
		exts:   []ExtensionType{ExtServerName},
		data:   nil,
		client: lneto.ErrTruncatedFrame,
		server: nil, // The server's acknowledgement.
	}, {
		name:   "sni not host_name",
		exts:   []ExtensionType{ExtServerName},
		data:   vec16(b(1), u16(3), b('a', 'b', 'c')),
		client: lneto.ErrInvalidField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "sni two hosts",
		exts:   []ExtensionType{ExtServerName},
		data:   vec16(b(0), u16(1), b('a'), b(0), u16(1), b('b')),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "sni zero length host",
		exts:   []ExtensionType{ExtServerName},
		data:   vec16(b(0), u16(0)),
		client: lneto.ErrTruncatedFrame, // Shorter than the shortest valid list.
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "sni host length too long",
		exts:   []ExtensionType{ExtServerName},
		data:   vec16(b(0), u16(4), b('a', 'b', 'c')),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrInvalidLengthField,
	},

	// supported_groups, signature_algorithms and signature_algorithms_cert are
	// all lists of 16-bit codes and share one branch.
	{
		name:   "code list two entries",
		exts:   []ExtensionType{ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert},
		data:   vec16(u16(uint16(GroupX25519)), u16(uint16(GroupSECP256R1))),
		client: nil,
		server: nil,
	}, {
		name:   "code list one entry",
		exts:   []ExtensionType{ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert},
		data:   vec16(u16(uint16(GroupX25519))),
		client: nil,
		server: nil,
	}, {
		name:   "code list odd length",
		exts:   []ExtensionType{ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert},
		data:   vec16(u16(uint16(GroupX25519)), b(0x00)),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "code list empty",
		exts:   []ExtensionType{ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert},
		data:   vec16(),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "code list length too long",
		exts:   []ExtensionType{ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert},
		data:   setLen16(vec16(u16(uint16(GroupX25519))), +2),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrTruncatedFrame,
	},

	// supported_versions, RFC 8446 4.2.1. A client lists, a server names one.
	{
		name:   "versions client list",
		exts:   []ExtensionType{ExtSupportedVersions},
		data:   vec8(u16(VersionTLS13)),
		client: nil,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "versions server selection",
		exts:   []ExtensionType{ExtSupportedVersions},
		data:   u16(VersionTLS13),
		client: lneto.ErrTruncatedFrame,
		server: nil,
	}, {
		name:   "versions list odd length",
		exts:   []ExtensionType{ExtSupportedVersions},
		data:   vec8(u16(VersionTLS13), b(0x00)),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "versions list empty",
		exts:   []ExtensionType{ExtSupportedVersions},
		data:   vec8(),
		client: lneto.ErrInvalidLengthField,
		server: lneto.ErrInvalidLengthField,
	},

	// key_share, RFC 8446 4.2.8.
	{
		name:   "key share client one entry",
		exts:   []ExtensionType{ExtKeyShare},
		data:   vec16(share(GroupX25519, key32)),
		client: nil,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "key share client two entries",
		exts:   []ExtensionType{ExtKeyShare},
		data:   vec16(share(GroupX25519, key32), share(GroupSECP256R1, key32)),
		client: nil,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "key share server entry",
		exts:   []ExtensionType{ExtKeyShare},
		data:   share(GroupX25519, key32),
		client: lneto.ErrInvalidLengthField,
		server: nil,
	}, {
		name:   "key share hello retry request group",
		exts:   []ExtensionType{ExtKeyShare},
		data:   u16(uint16(GroupX25519)),
		client: lneto.ErrTruncatedFrame,
		server: nil, // A HelloRetryRequest carries the group alone.
	}, {
		name:   "key share empty client shares",
		exts:   []ExtensionType{ExtKeyShare},
		data:   vec16(),
		client: nil, // A client soliciting a HelloRetryRequest.
		server: nil, // Shape of a group-only entry; the group itself is unchecked.
	}, {
		name:   "key share client zero length key",
		exts:   []ExtensionType{ExtKeyShare},
		data:   vec16(share(GroupX25519, nil)),
		client: lneto.ErrInvalidLengthField,
		// A server reads the list length as its group and the group as a key
		// length, which then overruns.
		server: lneto.ErrTruncatedFrame,
	}, {
		name:   "key share server zero length key",
		exts:   []ExtensionType{ExtKeyShare},
		data:   share(GroupX25519, nil),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrInvalidLengthField,
	}, {
		name:   "key share key length too long",
		exts:   []ExtensionType{ExtKeyShare},
		data:   setLen16(vec16(share(GroupX25519, key32)), +2),
		client: lneto.ErrTruncatedFrame,
		server: lneto.ErrInvalidLengthField,
	},
}

// TestValidateTypeTable checks the shape each extension is allowed to take in
// each direction.
func TestValidateTypeTable(t *testing.T) {
	for _, tc := range extCases {
		for _, ext := range tc.exts {
			for _, sentByServer := range [2]bool{false, true} {
				want := tc.client
				dir := "client"
				if sentByServer {
					want, dir = tc.server, "server"
				}
				t.Run(fmt.Sprintf("%s/ext%d/%s", tc.name, ext, dir), func(t *testing.T) {
					ef, err := NewExtensionFrame(frame(ext, tc.data))
					if err != nil {
						t.Fatalf("frame: %s", err)
					}
					var vld lneto.Validator
					if checked := ef.ValidateType(&vld, sentByServer); !checked {
						t.Fatalf("extension %d not checked by ValidateType", ext)
					}
					got := vld.ErrPop()
					if !errors.Is(got, want) {
						t.Errorf("data=%x err=%v, want %v", tc.data, got, want)
					}
				})
			}
		}
	}
}

// TestValidateTypeTruncation feeds every truncation of every table case to
// ValidateType. Any error is fine, a panic is not: a validator must decide on
// the bytes it was handed and never index past them.
func TestValidateTypeTruncation(t *testing.T) {
	for _, tc := range extCases {
		for _, ext := range tc.exts {
			// The header declares the truncated length so the bytes reach the
			// validator; NewExtensionFrame would reject a frame cut short of it.
			for n := 0; n <= len(tc.data); n++ {
				ef, err := NewExtensionFrame(frame(ext, tc.data[:n]))
				if err != nil {
					t.Fatalf("%s: frame of %d bytes: %s", tc.name, n, err)
				}
				var vld lneto.Validator
				ef.ValidateType(&vld, false)
				vld.ResetErr()
				ef.ValidateType(&vld, true)
			}
		}
	}
}

// TestValidateTypeRFC8448 walks the extensions of a real handshake to catch a
// validator tightened past traffic that must be accepted.
func TestValidateTypeRFC8448(t *testing.T) {
	var ch HelloClientMsg
	if _, err := ch.Decode(rfc8448.ClientHello[SizeHeaderHandshake:]); err != nil {
		t.Fatal(err)
	}
	walkExtensions(t, ch.Extensions(), false, func(ExtensionFrame) {})
	var sh HelloServerMsg
	if _, err := sh.Decode(rfc8448.ServerHello[SizeHeaderHandshake:]); err != nil {
		t.Fatal(err)
	}
	walkExtensions(t, sh.Extensions(), true, func(ExtensionFrame) {})
}

// TestNextCertificateEntry walks certificate_list bodies and checks the entries
// found before the first error, and that error.
func TestNextCertificateEntry(t *testing.T) {
	cert1, cert2 := b(1, 2, 3), b(4, 5)
	ext := frame(ExtSignedCertificateTimestamp, b(9))
	type certExts struct{ cert, exts []byte }
	tests := []struct {
		name    string
		list    []byte
		want    []certExts // Entries walked before wantErr.
		wantErr error
	}{
		{name: "one", list: entry(cert1, nil), want: []certExts{{cert1, nil}}},
		{name: "two", list: concat([][]byte{entry(cert1, nil), entry(cert2, nil)}), want: []certExts{{cert1, nil}, {cert2, nil}}},
		{name: "extensions", list: entry(cert1, ext), want: []certExts{{cert1, ext}}},
		{name: "empty cert", list: entry(nil, nil), wantErr: lneto.ErrInvalidLengthField},
		{name: "short cert length", list: b(0, 0), wantErr: lneto.ErrTruncatedFrame},
		{name: "cert past list", list: b(0, 0, 5, 1, 2), wantErr: lneto.ErrTruncatedFrame},
		{name: "no extensions length", list: vec24(cert1), wantErr: lneto.ErrTruncatedFrame},
		{name: "extensions past list", list: append(vec24(cert1), 0, 5, 1), wantErr: lneto.ErrTruncatedFrame},
		{name: "second truncated", list: concat([][]byte{entry(cert1, nil), b(0, 0)}), want: []certExts{{cert1, nil}}, wantErr: lneto.ErrTruncatedFrame},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got []certExts
			var err error
			for list := test.list; len(list) > 0 && err == nil; {
				var e certExts
				var n int
				e.cert, e.exts, n, err = NextCertificateEntry(list)
				if err == nil {
					got = append(got, e)
					list = list[n:]
				}
			}
			if err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
			if len(got) != len(test.want) {
				t.Fatalf("want %d entries, got %d", len(test.want), len(got))
			}
			for i := range got {
				if string(got[i].cert) != string(test.want[i].cert) || string(got[i].exts) != string(test.want[i].exts) {
					t.Errorf("entry %d: want %x/%x, got %x/%x", i, test.want[i].cert, test.want[i].exts, got[i].cert, got[i].exts)
				}
			}
		})
	}
}

// TestNextCertificateEntryTruncation cuts a two entry list at every length: only
// cuts at an entry boundary walk without error.
func TestNextCertificateEntryTruncation(t *testing.T) {
	first := entry(b(1, 2, 3), frame(ExtSignedCertificateTimestamp, b(9)))
	full := append(first, entry(b(4, 5), nil)...)
	for n := range len(full) + 1 {
		var err error
		for list := full[:n]; len(list) > 0 && err == nil; {
			var k int
			_, _, k, err = NextCertificateEntry(list)
			list = list[k:]
		}
		boundary := n == 0 || n == len(first) || n == len(full)
		if (err == nil) != boundary {
			t.Errorf("cut at %d: boundary=%v, got error %v", n, boundary, err)
		}
	}
}

// TestNextCertificateEntryRFC8448 walks the one certificate of the RFC 8448 server.
func TestNextCertificateEntryRFC8448(t *testing.T) {
	list := rfc8448CertificateList(t)
	cert, exts, n, err := NextCertificateEntry(list)
	if err != nil {
		t.Fatal(err)
	} else if n != len(list) {
		t.Errorf("entry is %d bytes, want the whole %d byte list", n, len(list))
	} else if len(exts) != 0 || len(cert) != 0x1b0 || cert[0] != 0x30 {
		t.Errorf("got %d byte cert starting %#x and %d bytes of extensions", len(cert), cert[0], len(exts))
	}
}

// FuzzNextCertificateEntry walks arbitrary lists: every entry returned must be a
// view of exactly the bytes its length fields frame.
func FuzzNextCertificateEntry(f *testing.F) {
	f.Add(entry(b(1, 2, 3), frame(ExtSignedCertificateTimestamp, b(9))))
	f.Add(b(0, 0, 5, 1, 2))
	f.Add(rfc8448.Certificate[SizeHeaderHandshake+4:])
	f.Fuzz(func(t *testing.T, list []byte) {
		for len(list) > 0 {
			cert, exts, n, err := NextCertificateEntry(list)
			if err != nil {
				return
			} else if n != 3+len(cert)+2+len(exts) || n > len(list) {
				t.Fatalf("n=%d does not frame %d byte cert and %d byte extensions in %d bytes", n, len(cert), len(exts), len(list))
			} else if len(cert) == 0 || &cert[0] != &list[3] {
				t.Fatal("cert is not a view of cert_data")
			} else if len(exts) > 0 && &exts[0] != &list[3+len(cert)+2] {
				t.Fatal("exts is not a view of extensions")
			}
			list = list[n:]
		}
	})
}

// TestEncoderCertificate encodes Certificate messages and walks them back with NextCertificateEntry.
func TestEncoderCertificate(t *testing.T) {
	errCert := errors.New("cert unavailable")
	two := &testChain{certs: [][]byte{b(1, 2, 3), b(4, 5)}}
	tests := []struct {
		name    string
		reqCtx  []byte
		chain   lcrypto.CertChain
		bufLen  int // 0 for plenty.
		wantErr error
	}{
		{name: "two", chain: two},
		{name: "request context", reqCtx: b(7, 7), chain: two},
		{name: "nil chain"},
		{name: "short buffer", chain: two, bufLen: 12},
		{name: "short for header", chain: two, bufLen: 3},
		{name: "cert error", chain: &testChain{certs: [][]byte{b(1)}, err: errCert}, wantErr: errCert},
		{name: "empty cert", chain: &testChain{certs: [][]byte{{}}}, wantErr: lneto.ErrInvalidLengthField},
		{name: "context too long", reqCtx: make([]byte, 256), wantErr: lneto.ErrInvalidLengthField},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wantErr := test.wantErr
			if test.bufLen > 0 {
				wantErr = lneto.ErrShortBuffer
			}
			buf := make([]byte, cmp.Or(test.bufLen, 512))
			var e Encoder
			e.Reset(buf, 0)
			msg := e.Certificate(test.reqCtx, test.chain)
			if err := e.Err(); err != wantErr {
				t.Fatalf("want error %v, got %v", wantErr, err)
			} else if err != nil {
				return
			}
			body := checkMessage(t, HandshakeTypeCertificate, msg, buf[:e.Len()])
			reqCtx, list, err := DecodeCertificate(body)
			if err != nil {
				t.Fatal(err)
			} else if !bytes.Equal(reqCtx, test.reqCtx) {
				t.Errorf("request context %x, want %x", reqCtx, test.reqCtx)
			}
			var want [][]byte
			if test.chain != nil {
				want = test.chain.(*testChain).certs
			}
			var got [][]byte
			for len(list) > 0 {
				cert, exts, n, err := NextCertificateEntry(list)
				if err != nil {
					t.Fatal(err)
				} else if len(exts) != 0 {
					t.Errorf("extensions %x, want none", exts)
				}
				got = append(got, cert)
				list = list[n:]
			}
			if len(got) != len(want) {
				t.Fatalf("got %d certs, want %d", len(got), len(want))
			}
			for i := range got {
				if !bytes.Equal(got[i], want[i]) {
					t.Errorf("cert %d: got %x, want %x", i, got[i], want[i])
				}
			}
		})
	}
}

// TestDecodeCertificate splits Certificate bodies into request context and certificate_list.
func TestDecodeCertificate(t *testing.T) {
	list := entry(b(1, 2, 3), nil)
	body := func(parts ...[]byte) []byte { return concat(parts) }
	tests := []struct {
		name     string
		body     []byte
		wantCtx  []byte
		wantList []byte
		wantErr  error
	}{
		{name: "empty context", body: body(vec8(), vec24(list)), wantList: list},
		{name: "context", body: body(vec8(b(7, 7)), vec24(list)), wantCtx: b(7, 7), wantList: list},
		{name: "empty list", body: body(vec8(), vec24())},
		{name: "empty body", wantErr: lneto.ErrTruncatedFrame},
		{name: "context past body", body: b(2, 7), wantErr: lneto.ErrTruncatedFrame},
		{name: "no list length", body: body(vec8(b(7)), b(0, 0)), wantErr: lneto.ErrTruncatedFrame},
		{name: "list length past body", body: body(vec8(), b(0, 0, byte(len(list)+1)), list), wantErr: lneto.ErrTruncatedFrame},
		{name: "trailing bytes", body: body(vec8(), vec24(list), b(0)), wantErr: lneto.ErrInvalidLengthField},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reqCtx, list, err := DecodeCertificate(test.body)
			if err != test.wantErr {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if err == nil && (!bytes.Equal(reqCtx, test.wantCtx) || !bytes.Equal(list, test.wantList)) {
				t.Errorf("want %x/%x, got %x/%x", test.wantCtx, test.wantList, reqCtx, list)
			}
		})
	}
}

// TestDecodeCertificateVerify splits CertificateVerify bodies into scheme and signature.
func TestDecodeCertificateVerify(t *testing.T) {
	const scheme = uint16(SigEd25519)
	sig := b(1, 2, 3, 4)
	body := func(parts ...[]byte) []byte { return concat(parts) }
	tests := []struct {
		name    string
		body    []byte
		wantSig []byte
		wantErr error
	}{
		{name: "signature", body: body(u16(scheme), vec16(sig)), wantSig: sig},
		{name: "empty signature", body: body(u16(scheme), vec16())},
		{name: "empty body", wantErr: lneto.ErrTruncatedFrame},
		{name: "no signature length", body: u16(scheme), wantErr: lneto.ErrTruncatedFrame},
		{name: "signature past body", body: body(u16(scheme), vec16(sig)[:5]), wantErr: lneto.ErrTruncatedFrame},
		{name: "trailing bytes", body: body(u16(scheme), vec16(sig), b(0)), wantErr: lneto.ErrInvalidLengthField},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotScheme, gotSig, err := DecodeCertificateVerify(test.body)
			if err != test.wantErr {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if err == nil && (gotScheme != scheme || !bytes.Equal(gotSig, test.wantSig)) {
				t.Errorf("want %#x/%x, got %#x/%x", scheme, test.wantSig, gotScheme, gotSig)
			}
		})
	}
}

// TestEncoderCertificateVerify encodes CertificateVerify messages and splits them back with DecodeCertificateVerify.
func TestEncoderCertificateVerify(t *testing.T) {
	const scheme = uint16(SigEd25519)
	errSign := errors.New("sign failed")
	content := []byte("signed content")
	tests := []struct {
		name      string
		signer    *testSigner
		bufLen    int // 0 for plenty.
		wantErr   error
		wantSigns int // Sign calls: an encoder that already failed must not sign.
	}{
		{name: "signs", signer: &testSigner{sig: b(9, 8, 7)}, wantSigns: 1},
		{name: "signer error", signer: &testSigner{err: errSign}, wantErr: errSign, wantSigns: 1},
		{name: "short for signature", signer: &testSigner{sig: make([]byte, 64)}, bufLen: 16, wantErr: lneto.ErrShortBuffer, wantSigns: 1},
		{name: "short for header", signer: &testSigner{sig: b(1)}, bufLen: 3, wantErr: lneto.ErrShortBuffer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buf := make([]byte, cmp.Or(test.bufLen, 512))
			var e Encoder
			e.Reset(buf, 0)
			msg := e.CertificateVerify(scheme, test.signer, content)
			if err := e.Err(); err != test.wantErr {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if test.signer.signs != test.wantSigns {
				t.Errorf("signed %d times, want %d", test.signer.signs, test.wantSigns)
			}
			if test.wantErr != nil {
				if msg != nil {
					t.Errorf("returned %x on failure", msg)
				}
				return
			}
			gotScheme, sig, err := DecodeCertificateVerify(checkMessage(t, HandshakeTypeCertificateVerify, msg, buf[:e.Len()]))
			if err != nil {
				t.Fatal(err)
			} else if gotScheme != scheme || !bytes.Equal(sig, test.signer.sig) {
				t.Errorf("want %#x/%x, got %#x/%x", scheme, test.signer.sig, gotScheme, sig)
			} else if !bytes.Equal(test.signer.content, content) {
				t.Errorf("signer got %q, want %q", test.signer.content, content)
			}
		})
	}
}

// TestEncoderExtensions writes one extension per row. ValidateType must accept it in its
// direction and its extension_data must equal the one built with the test's vector helpers.
func TestEncoderExtensions(t *testing.T) {
	schemes := []uint16{uint16(SigEd25519), uint16(SigECDSAP256SHA256)}
	groups := []uint16{uint16(GroupX25519), uint16(GroupSECP256R1)}
	key1, key2 := bytes.Repeat(b(1), 32), bytes.Repeat(b(2), 65)
	fill := func(share []byte, key []byte) { copy(share, key) }
	tests := []struct {
		name         string
		write        func(e *Encoder)
		bufLen       int  // 0 for plenty.
		sentByServer bool // Direction ValidateType checks.
		typ          ExtensionType
		data         []byte // Expected extension_data.
		wantErr      error
	}{
		{name: "signature_algorithms", write: func(e *Encoder) { e.SignatureAlgorithms(schemes) },
			typ: ExtSignatureAlgorithms, data: vec16(u16s(schemes...))},
		{name: "signature_algorithms one", write: func(e *Encoder) { e.SignatureAlgorithms(schemes[:1]) },
			typ: ExtSignatureAlgorithms, data: vec16(u16s(schemes[0]))},
		{name: "signature_algorithms none", write: func(e *Encoder) { e.SignatureAlgorithms(nil) },
			wantErr: lneto.ErrInvalidLengthField}, // supported_signature_algorithms<2..2^16-2>.
		{name: "supported_groups", write: func(e *Encoder) { e.SupportedGroups(groups) },
			typ: ExtSupportedGroups, data: vec16(u16s(groups...))},
		{name: "supported_groups none", write: func(e *Encoder) { e.SupportedGroups(nil) },
			wantErr: lneto.ErrInvalidLengthField}, // named_group_list<2..2^16-1>.
		{name: "supported_versions client", write: func(e *Encoder) { e.SupportedVersions(false) },
			typ: ExtSupportedVersions, data: vec8(u16(VersionTLS13))},
		{name: "supported_versions server", write: func(e *Encoder) { e.SupportedVersions(true) }, sentByServer: true,
			typ: ExtSupportedVersions, data: u16(VersionTLS13)},
		{name: "server_name", write: func(e *Encoder) { e.ServerName("example.com") },
			typ: ExtServerName, data: sni("example.com")},
		{name: "server_name empty", write: func(e *Encoder) { e.ServerName("") },
			wantErr: lneto.ErrInvalidLengthField}, // HostName<1..2^16-1>.
		{name: "server_name acknowledged", write: func(e *Encoder) { e.EndExtension(e.StartExtension(ExtServerName)) }, sentByServer: true,
			typ: ExtServerName},
		{name: "ALPN client", write: func(e *Encoder) { e.ALPN("h2") },
			typ: ExtALPN, data: vec16(name("h2"))},
		{name: "ALPN server", write: func(e *Encoder) { e.ALPN("http/1.1") }, sentByServer: true,
			typ: ExtALPN, data: vec16(name("http/1.1"))},
		{name: "ALPN empty", write: func(e *Encoder) { e.ALPN("") },
			wantErr: lneto.ErrInvalidLengthField}, // ProtocolName<1..2^8-1>.
		{name: "ALPN too long", write: func(e *Encoder) { e.ALPN(string(make([]byte, 256))) },
			wantErr: lneto.ErrInvalidLengthField},
		{name: "key_share client", write: func(e *Encoder) {
			ext := e.StartExtension(ExtKeyShare)
			list := e.Open(2)
			fill(e.KeyShareEntry(groups[0], len(key1)), key1)
			fill(e.KeyShareEntry(groups[1], len(key2)), key2)
			e.Close(list, 2)
			e.EndExtension(ext)
		}, typ: ExtKeyShare, data: vec16(share(GroupX25519, key1), share(GroupSECP256R1, key2))},
		{name: "key_share server", write: func(e *Encoder) {
			ext := e.StartExtension(ExtKeyShare)
			fill(e.KeyShareEntry(groups[0], len(key1)), key1)
			e.EndExtension(ext)
		}, sentByServer: true, typ: ExtKeyShare, data: share(GroupX25519, key1)},
		{name: "key share empty", write: func(e *Encoder) { e.KeyShareEntry(groups[0], 0) },
			wantErr: lneto.ErrInvalidLengthField}, // key_exchange<1..2^16-1>.
		{name: "unchecked extension", write: func(e *Encoder) {
			ext := e.StartExtension(ExtCookie)
			e.Bytes(b(1, 2, 3))
			e.EndExtension(ext)
		}, typ: ExtCookie, data: b(1, 2, 3)},
		{name: "short for list", write: func(e *Encoder) { e.SupportedGroups(groups) }, bufLen: 9,
			wantErr: lneto.ErrShortBuffer},
		{name: "short for key share", write: func(e *Encoder) { e.KeyShareEntry(groups[0], len(key1)) }, bufLen: 35,
			wantErr: lneto.ErrShortBuffer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buf := make([]byte, cmp.Or(test.bufLen, 256))
			var e Encoder
			e.Reset(buf, 0)
			test.write(&e)
			if err := e.Err(); err != test.wantErr {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if err != nil {
				return
			}
			ef, err := NewExtensionFrame(buf[:e.Len()])
			if err != nil {
				t.Fatal(err)
			} else if ef.Type() != test.typ || len(ef.RawData()) != e.Len() {
				t.Fatalf("extension %d of %d bytes, want %d of %d", ef.Type(), len(ef.RawData()), test.typ, e.Len())
			}
			var vld lneto.Validator
			ef.ValidateType(&vld, test.sentByServer)
			if err := vld.ErrPop(); err != nil {
				t.Fatal("ValidateType:", err)
			} else if !bytes.Equal(ef.Data(), test.data) {
				t.Errorf("want extension_data %x, got %x", test.data, ef.Data())
			}
		})
	}
}

// u16s concatenates big endian values.
func u16s(vals ...uint16) []byte {
	var v []byte
	for _, val := range vals {
		v = append(v, u16(val)...)
	}
	return v
}

// testSigner is a Credential signing with sig, or failing with err. It counts Sign calls and keeps the content signed.
type testSigner struct {
	testChain
	sig     []byte
	err     error
	signs   int
	content []byte
}

func (s *testSigner) Scheme(offered []uint16) uint16 { return uint16(SigEd25519) }

func (s *testSigner) Sign(dst, msg []byte, scheme uint16) (int, error) {
	s.signs++
	s.content = bytes.Clone(msg)
	if s.err != nil {
		return 0, s.err
	} else if len(dst) < len(s.sig) {
		return len(s.sig), io.ErrShortBuffer
	}
	return copy(dst, s.sig), nil
}

// testChain is an in-memory CertChain. Cert fails with err when set.
type testChain struct {
	certs [][]byte
	err   error
}

func (c *testChain) NumCerts() int                  { return len(c.certs) }
func (c *testChain) CertView(i int) ([]byte, error) { return c.certs[i], nil }

func (c *testChain) Cert(dst []byte, i int) (int, error) {
	if c.err != nil {
		return 0, c.err
	} else if len(dst) < len(c.certs[i]) {
		return len(c.certs[i]), io.ErrShortBuffer
	}
	return copy(dst, c.certs[i]), nil
}

// rfc8448CertificateList returns the certificate_list body of the RFC 8448 server Certificate.
func rfc8448CertificateList(t *testing.T) []byte {
	reqCtx, list, err := DecodeCertificate(rfc8448.Certificate[SizeHeaderHandshake:])
	if err != nil {
		t.Fatal(err)
	} else if len(reqCtx) != 0 {
		t.Fatal("RFC 8448 Certificate has a request context")
	}
	return list
}

// checkMessage checks msg is the handshake message of typ that was encoded and returns its body.
func checkMessage(t *testing.T, typ HandshakeType, msg, encoded []byte) []byte {
	t.Helper()
	if len(msg) < SizeHeaderHandshake || !bytes.Equal(msg, encoded) {
		t.Fatalf("returned message %x is not the encoded %x", msg, encoded)
	} else if HandshakeType(msg[0]) != typ || int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) != len(msg)-SizeHeaderHandshake {
		t.Fatalf("bad handshake header %x", msg[:SizeHeaderHandshake])
	}
	return msg[SizeHeaderHandshake:]
}

// entry builds a CertificateEntry.
func entry(cert, exts []byte) []byte { return append(vec24(cert), vec16(exts)...) }

// vec24 concatenates body behind the 3-byte length prefix of a TLS vector.
func vec24(body ...[]byte) []byte {
	v := concat(body)
	return append([]byte{byte(len(v) >> 16), byte(len(v) >> 8), byte(len(v))}, v...)
}

// frame prepends the extension header to data, so no case can accidentally
// exercise NewExtensionFrame's length check in place of a validator.
func frame(ext ExtensionType, data []byte) []byte {
	return append(append(u16(uint16(ext)), u16(uint16(len(data)))...), data...)
}

func b(v ...byte) []byte { return v }

func u16(v uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return buf[:]
}

// vec8 concatenates body behind the 1-byte length prefix of a TLS vector.
func vec8(body ...[]byte) []byte {
	v := concat(body)
	return append([]byte{byte(len(v))}, v...)
}

// vec16 concatenates body behind the 2-byte length prefix of a TLS vector.
func vec16(body ...[]byte) []byte {
	v := concat(body)
	return append(u16(uint16(len(v))), v...)
}

// name builds an ALPN ProtocolName.
func name(s string) []byte { return vec8([]byte(s)) }

// sni builds a ServerNameList holding one host_name.
func sni(host string) []byte {
	return vec16(b(0), u16(uint16(len(host))), []byte(host))
}

// share builds a KeyShareEntry.
func share(g NamedGroup, key []byte) []byte {
	return append(u16(uint16(g)), vec16(key)...)
}

// setLen16 adds delta to the 2-byte length prefix at the start of v, making it
// lie about the bytes that follow.
func setLen16(v []byte, delta int) []byte {
	v = append([]byte{}, v...)
	binary.BigEndian.PutUint16(v, uint16(int(binary.BigEndian.Uint16(v))+delta))
	return v
}

func concat(parts [][]byte) []byte {
	var v []byte
	for _, p := range parts {
		v = append(v, p...)
	}
	return v
}
