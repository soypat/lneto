package rtsp

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/soypat/lneto"
)

func TestNextInterleaved(t *testing.T) {
	const pkt = "$\x03\x00\x05media"
	for n := range len(pkt) {
		want := SizeInterleaved
		if n >= SizeInterleaved {
			want = len(pkt)
		}
		if _, _, need, err := NextInterleaved([]byte(pkt[:n])); err != lneto.ErrTruncatedFrame || need != want {
			t.Errorf("%d bytes: want %d needed, got %d,%v", n, want, need, err)
		}
	}
	channel, media, n, err := NextInterleaved([]byte(pkt + "RTSP"))
	if err != nil || channel != 3 || string(media) != "media" || n != len(pkt) {
		t.Errorf("got %d,%q,%d,%v", channel, media, n, err)
	}
	if _, _, _, err = NextInterleaved([]byte("RTSP/1.0 200 OK")); err != lneto.ErrInvalidField {
		t.Errorf("want %v, got %v", lneto.ErrInvalidField, err)
	}
	var hdr [SizeInterleaved]byte
	if PutInterleaved(hdr[:], 3, 5); string(hdr[:]) != pkt[:SizeInterleaved] {
		t.Errorf("got header %x", hdr)
	}
}

func TestParseFirstLine(t *testing.T) {
	status := func(b []byte) (string, int, error) {
		code, reason, n, err := ParseStatusLine(b)
		return fmt.Sprintf("%d %s", uint16(code), reason), n, err
	}
	request := func(b []byte) (string, int, error) {
		method, uri, n, err := ParseRequestLine(b)
		return fmt.Sprintf("%s %s", method, uri), n, err
	}
	for _, test := range []struct {
		parse   func(b []byte) (string, int, error)
		line    string
		want    string
		wantErr error
	}{
		{parse: status, line: "RTSP/1.0 200 OK\r\n", want: "200 OK"},
		{parse: status, line: "RTSP/1.0 454 Session Not Found\r\n", want: "454 Session Not Found"},
		{parse: status, line: "RTSP/1.0 200 \r\n", want: "200 "},
		{parse: status, line: "RTSP/1.0 200\r\n", want: "200 "},
		{parse: status, line: "RTSP/1.0 200 OK\n", want: "200 OK"},
		{parse: status, line: "RTSP/1.0 200 OK\r", wantErr: lneto.ErrTruncatedFrame},
		{parse: status, line: "", wantErr: lneto.ErrTruncatedFrame},
		{parse: status, line: "RTSP/2.0 200 OK\r\n", wantErr: lneto.ErrUnsupported},
		{parse: status, line: "HTTP/1.1 200 OK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0 20 OK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0 2000 OK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0 099 OK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0 2x0 OK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: status, line: "RTSP/1.0 200 O\rK\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: "OPTIONS * RTSP/1.0\r\n", want: "OPTIONS *"},
		{parse: request, line: "SET_PARAMETER rtsp://10.0.0.7/a RTSP/1.0\r\n", want: "SET_PARAMETER rtsp://10.0.0.7/a"},
		{parse: request, line: "OPTIONS * RTSP/1.0", wantErr: lneto.ErrTruncatedFrame},
		{parse: request, line: "OPTIONS * RTSP/2.0\r\n", wantErr: lneto.ErrUnsupported},
		{parse: request, line: "GET / HTTP/1.1\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: "OPTIONS *\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: "OPTIONS  RTSP/1.0\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: " * RTSP/1.0\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: "OPTIONS a b RTSP/1.0\r\n", wantErr: lneto.ErrInvalidField},
		{parse: request, line: "\r\n", wantErr: lneto.ErrInvalidField},
	} {
		got, n, err := test.parse([]byte(test.line + "CSeq: 1\r\n")[:len(test.line)])
		if !errors.Is(err, test.wantErr) {
			t.Errorf("%q: want error %v, got %v", test.line, test.wantErr, err)
		} else if err == nil && (got != test.want || n != len(test.line)) {
			t.Errorf("%q: got %q of length %d", test.line, got, n)
		}
	}
}

func TestParseSession(t *testing.T) {
	for _, test := range []struct {
		value   string
		id      string
		timeout uint32
		wantErr error
	}{
		{value: "12345678", id: "12345678", timeout: DefaultSessionTimeout},
		{value: "a$-_.+;timeout=30", id: "a$-_.+", timeout: 30},
		{value: "abc ; Timeout = 90 ;x", id: "abc", timeout: 90},
		{value: "abc;timeout=", id: "abc", timeout: DefaultSessionTimeout},
		{value: "abc;timeout=-1", id: "abc", timeout: DefaultSessionTimeout},
		{value: "abc;timeout=0", id: "abc", timeout: DefaultSessionTimeout},
		{value: "", wantErr: lneto.ErrInvalidField},
		{value: ";timeout=30", wantErr: lneto.ErrInvalidField},
		{value: "a b", wantErr: lneto.ErrInvalidField},
		{value: "a\tb", wantErr: lneto.ErrInvalidField},
	} {
		id, timeout, err := ParseSession([]byte(test.value))
		if !errors.Is(err, test.wantErr) {
			t.Errorf("%q: want error %v, got %v", test.value, test.wantErr, err)
		} else if err == nil && (string(id) != test.id || timeout != test.timeout) {
			t.Errorf("%q: got %q,%d", test.value, id, timeout)
		}
	}
}

func TestParseTransport(t *testing.T) {
	for _, test := range []struct {
		value   string
		want    TransportSpec
		wantErr error
	}{
		{value: "RTP/AVP/TCP;unicast;interleaved=2-3", want: TransportSpec{Interleaved: true, Channel: 2, ControlChannel: 3}},
		{value: `RTP/AVP/TCP;interleaved=0-1;ssrc=1A2B;mode="PLAY"`, want: TransportSpec{Interleaved: true, ControlChannel: 1}},
		{value: "RTP/AVP/TCP;unicast;interleaved=4", want: TransportSpec{Interleaved: true, Channel: 4, ControlChannel: 5}},
		{value: "rtp/avp/tcp; Unicast; Interleaved=2-3", want: TransportSpec{Interleaved: true, Channel: 2, ControlChannel: 3}},
		{
			value: "RTP/AVP;unicast;client_port=5000-5001;server_port=6970-6971",
			want:  TransportSpec{ClientPort: 5000, ClientControlPort: 5001, ServerPort: 6970, ServerControlPort: 6971},
		},
		{
			value: "RTP/AVP/UDP;unicast;source=10.0.0.7;client_port=5000;server_port=6970",
			want:  TransportSpec{ClientPort: 5000, ClientControlPort: 5001, ServerPort: 6970, ServerControlPort: 6971},
		},
		{value: "RTP/AVP;unicast;client_port=5000-5001", want: TransportSpec{ClientPort: 5000, ClientControlPort: 5001}},
		{value: "RTP/AVP;client_port=5000-5001,RTP/AVP/TCP;interleaved=0-1", want: TransportSpec{ClientPort: 5000, ClientControlPort: 5001}},
		{value: "RTP/AVP;multicast;port=5000-5001", wantErr: lneto.ErrUnsupported},
		{value: "RTP/SAVP;unicast;client_port=5000-5001", wantErr: lneto.ErrUnsupported},
		{value: "", wantErr: lneto.ErrUnsupported},
		{value: "RTP/AVP/TCP;interleaved=0-256", wantErr: lneto.ErrInvalidField},
		{value: "RTP/AVP/TCP;interleaved=255", wantErr: lneto.ErrInvalidField},
		{value: "RTP/AVP/TCP;interleaved=1-1", wantErr: lneto.ErrInvalidField},
		{value: "RTP/AVP/TCP;interleaved=", wantErr: lneto.ErrInvalidField},
		{value: "RTP/AVP;client_port=5000-5001;server_port=65536", wantErr: lneto.ErrInvalidField},
		{value: "RTP/AVP;client_port=5000-x", wantErr: lneto.ErrInvalidField},
	} {
		got, err := ParseTransport([]byte(test.value))
		if !errors.Is(err, test.wantErr) {
			t.Errorf("%q: want error %v, got %v", test.value, test.wantErr, err)
		} else if err != nil {
			continue
		} else if got != test.want {
			t.Errorf("%q: got %+v", test.value, got)
		}
		dst := bytes.Repeat([]byte{0xff}, 128)
		n, err := got.Put(dst)
		if err != nil {
			t.Fatal(err)
		} else if again, err := ParseTransport(dst[:n]); err != nil || again != got {
			t.Errorf("%q: put %q parses to %+v,%v", test.value, dst[:n], again, err)
		}
		for short := range n {
			if _, err := got.Put(dst[:short:short]); err != lneto.ErrShortBuffer {
				t.Fatalf("want %v for %d bytes, got %v", lneto.ErrShortBuffer, short, err)
			}
		}
	}
}

func TestMethodFromBytes(t *testing.T) {
	for m := MethodOptions; m <= MethodRecord; m++ {
		if got := MethodFromBytes([]byte(m.String())); got != m {
			t.Errorf("want %s, got %s", m, got)
		}
	}
	for _, name := range []string{"", "options", "undefined", "GET"} {
		if got := MethodFromBytes([]byte(name)); got != 0 {
			t.Errorf("want no method for %q, got %s", name, got)
		}
	}
}
