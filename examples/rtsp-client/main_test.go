//go:build !tinygo && linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/media/rtp"
)

func TestH264(t *testing.T) {
	const sc = startCode
	type packet struct {
		payload string
		lost    uint16
		err     error
	}
	for _, test := range []struct {
		name    string
		fmtp    string
		size    int // Of buffer, 64 if 0.
		packets []packet
		want    string
	}{
		{name: "single", packets: []packet{{payload: "\x41a"}, {payload: "\x41b"}}, want: sc + "\x41a" + sc + "\x41b"},
		{name: "aggregated", packets: []packet{{payload: "\x18\x00\x02\x67s\x00\x03\x68pp"}}, want: sc + "\x67s" + sc + "\x68pp"},
		{name: "aggregated lies", packets: []packet{{payload: "\x18\x00\x05\x67s", err: lneto.ErrInvalidLengthField}}},
		{name: "aggregated empty", packets: []packet{{payload: "\x18\x00\x00\x67s", err: lneto.ErrInvalidLengthField}}},
		{name: "aggregated cut", packets: []packet{{payload: "\x18\x00\x02\x67s\x00", err: lneto.ErrTruncatedFrame}}},
		{name: "fragments", packets: []packet{{payload: "\x5c\x81a"}, {payload: "\x5c\x01b"}, {payload: "\x5c\x41c"}}, want: sc + "\x41abc"},
		{name: "fragment lost", packets: []packet{{payload: "\x5c\x81a"}, {payload: "\x5c\x41c", lost: 1}, {payload: "\x41d"}}, want: sc + "\x41a" + sc + "\x41d"},
		{name: "first fragment lost", packets: []packet{{payload: "\x5c\x01b"}, {payload: "\x5c\x41c"}}},
		{name: "key frame", fmtp: "packetization-mode=1;sprop-parameter-sets=Z3M=,aHBw", packets: []packet{{payload: "\x65i"}, {payload: "\x65j"}}, want: sc + "\x67s" + sc + "\x68pp" + sc + "\x65i" + sc + "\x65j"},
		{name: "key frame with parameters", fmtp: "sprop-parameter-sets=Z3M=", packets: []packet{{payload: "\x67S"}, {payload: "\x65i"}}, want: sc + "\x67S" + sc + "\x65i"},
		{name: "too large", size: 7, packets: []packet{{payload: "\x41abc", err: lneto.ErrBufferFull}}},
		{name: "interleaved", packets: []packet{{payload: "\x19abcd", err: lneto.ErrUnsupported}}},
		{name: "short", packets: []packet{{payload: "\x41", err: lneto.ErrTruncatedFrame}, {payload: "", err: lneto.ErrTruncatedFrame}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var h h264
			if err := h.Open(&rtp.Params{Fmtp: []byte(test.fmtp)}); err != nil {
				t.Fatal(err)
			}
			if test.size == 0 {
				test.size = 64
			}
			dst := make([]byte, test.size)
			n := 0
			for i, pkt := range test.packets {
				length, done, err := h.Depacketize(dst, n, &rtp.Packet{Payload: []byte(pkt.payload), Lost: pkt.lost, Marker: i == len(test.packets)-1})
				if !errors.Is(err, pkt.err) {
					t.Fatalf("packet %d: want error %v, got %v", i, pkt.err, err)
				} else if err == nil {
					n = length
				}
				if err != lneto.ErrBufferFull && done != (i == len(test.packets)-1) {
					t.Errorf("packet %d: got done=%v", i, done)
				}
			}
			if got := string(dst[:n]); got != test.want {
				t.Errorf("want %q, got %q", test.want, got)
			}
		})
	}
}

// TestPasswordDigest checks against the example of RFC 2617 3.5.
func TestPasswordDigest(t *testing.T) {
	const challenge = `Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`
	pw := password{user: "Mufasa", pass: "Circle Of Life", cnonce: "0a4f113b"}
	if pw.Rank([]byte(challenge)) <= 0 {
		t.Fatal("challenge not accepted")
	}
	const uri = "/dir/index.html"
	dst := make([]byte, len(challenge)+len(uri)+pw.Overhead())
	n, err := pw.Authorize(dst, []byte(challenge), "GET", []byte(uri))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`response="6629fae49393a05397450978507c4ef1"`, "nc=00000001", `opaque="5ccc069c403ebaf9f0171e9517f40e41"`, `uri="/dir/index.html"`,
	} {
		if !strings.Contains(string(dst[:n]), want) {
			t.Errorf("want %s in %s", want, dst[:n])
		}
	}
	for _, refused := range []string{"", "Basic realm=\"x\"", `Digest realm="x", nonce="y", algorithm=SHA-256`} {
		if pw.Rank([]byte(refused)) != 0 {
			t.Errorf("want %q not accepted", refused)
		}
	}
	pw.allowBasic = true
	if basic, digest := pw.Rank([]byte(`Basic realm="x"`)), pw.Rank([]byte(challenge)); basic <= 0 || basic >= digest {
		t.Errorf("want Basic allowed but below Digest, got ranks %d and %d", basic, digest)
	}
}
