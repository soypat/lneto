package websocket

import (
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
)

// Opening handshake of the example in RFC 6455 1.3, whose nonce is "the sample nonce".
const (
	testNonce    = "the sample nonce"
	testKey      = "dGhlIHNhbXBsZSBub25jZQ=="
	testAccept   = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	testResponse = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + testAccept + "\r\n\r\n"
)

// parseTestRequest parses the request in wire into hdr. Returns an error if it is not for a websocket connection with testKey.
func parseTestRequest(hdr *httpraw.HeaderV1, wire []byte) error {
	if err := hdr.ParseBytes(false, wire); err != nil {
		return err
	}
	if string(hdr.Method()) != "GET" || string(hdr.Protocol()) != "HTTP/1.1" ||
		!hdr.HasToken("Upgrade", "websocket") || !hdr.HasToken("Connection", "Upgrade") ||
		string(hdr.Get("Sec-WebSocket-Version")) != "13" || string(hdr.Get("Sec-WebSocket-Key")) != testKey {
		return errTest("not a websocket request")
	}
	return nil
}

func TestValidateResponse(t *testing.T) {
	for _, test := range []struct {
		old, new string // What is replaced in a valid response.
		wantErr  error
	}{
		{},
		{old: "Switching Protocols", new: ""},
		{old: "Upgrade: websocket\r\nConnection: Upgrade", new: "connection: upgrade\r\nupgrade: WebSocket"},
		{old: "101 Switching Protocols", new: "200 OK", wantErr: lneto.ErrConnRefused},
		{old: "101 Switching Protocols", new: "403 Forbidden", wantErr: lneto.ErrConnRefused},
		{old: "Upgrade: websocket\r\n", wantErr: lneto.ErrInvalidField},
		{old: "Connection: Upgrade\r\n", wantErr: lneto.ErrInvalidField},
		{old: "Sec-WebSocket-Accept: " + testAccept + "\r\n", wantErr: lneto.ErrInvalidField},
		{old: testAccept, new: strings.ToLower(testAccept), wantErr: lneto.ErrInvalidField},
		{old: testAccept, new: testKey, wantErr: lneto.ErrInvalidField},
		{old: "\r\n\r\n", new: "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", wantErr: lneto.ErrUnsupported},
	} {
		if !strings.Contains(testResponse, test.old) {
			t.Fatal("nothing to replace", test.old)
		}
		var hdr httpraw.HeaderV1
		err := hdr.ParseBytes(true, []byte(strings.Replace(testResponse, test.old, test.new, 1)))
		if err != nil {
			t.Fatal(test.new, err)
		}
		if err = ValidateResponse(&hdr, []byte(testAccept)); err != test.wantErr {
			t.Errorf("%q to %q: want error %v, got %v", test.old, test.new, test.wantErr, err)
		}
	}
}

func TestStageRequest(t *testing.T) {
	nonce := [16]byte([]byte(testNonce))
	var hdr httpraw.HeaderV1
	hdr.SetRequestTarget("/chat")
	hdr.Set("Host", "server.example.com")
	hdr.Set("Origin", "http://example.com")
	if err := StageRequest(&hdr, &nonce); err != nil {
		t.Fatal(err)
	}
	wire, err := hdr.AppendRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	var got httpraw.HeaderV1
	err = parseTestRequest(&got, wire)
	if err != nil {
		t.Errorf("%v: %q", err, wire)
	} else if string(got.RequestTarget()) != "/chat" || string(got.Get("Origin")) != "http://example.com" {
		t.Errorf("fields of caller lost in %q", wire)
	}

	// No more than the memory given is used.
	const enough = 256
	for size := httpraw.MinimumHeaderV1BufferLength; size <= enough; size++ {
		hdr.ConfigBufferGrowth(false)
		hdr.Reset(make([]byte, 0, size), 8)
		err = StageRequest(&hdr, &nonce)
		if err != nil && err != httpraw.ErrBufferExhausted || err != nil && size == enough {
			t.Errorf("%d byte buffer: unexpected error %v", size, err)
		} else if err == nil && string(hdr.Get("Sec-WebSocket-Key")) != testKey {
			t.Errorf("%d byte buffer: incomplete request without error", size)
		}
	}

	// A field that does not fit in number is an error, even if the key is set over that of the caller.
	// Returned nil with fields missing.
	for fields := 1; fields <= 4; fields++ {
		var hdr httpraw.HeaderV1
		hdr.ConfigBufferGrowth(false)
		hdr.Reset(make([]byte, 0, enough), fields)
		hdr.Set("Sec-WebSocket-Key", testKey)
		err = StageRequest(&hdr, &nonce)
		if fits := fields == 4; (err == nil) != fits || !fits && err != httpraw.ErrBufferExhausted {
			t.Errorf("header of %d fields: unexpected error %v", fields, err)
		}
	}
}
