package httpraw

import (
	"crypto/sha1"
	"testing"
)

func TestAppendWebsocketAccept(t *testing.T) {
	// Example in RFC 6455 1.3.
	key, accept := []byte("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	hash := sha1.New()
	for range 2 { // The hash is reusable, whatever was written to it.
		if got := AppendWebsocketAccept([]byte("a"), key, hash); string(got) != "a"+accept {
			t.Errorf("want a%s, got %s", accept, got)
		}
		hash.Write([]byte("b"))
	}
	var buf [48]byte
	allocs := testing.AllocsPerRun(10, func() { AppendWebsocketAccept(buf[:0], key, hash) })
	if allocs != 0 {
		t.Errorf("want no allocations with enough capacity, got %v", allocs)
	}
}
