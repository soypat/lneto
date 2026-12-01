package udp

import (
	"testing"

	"github.com/soypat/lneto/ethernet"
)

// TestHandler_ReadNextEmptyBuffer checks a zero-length read dequeues and
// discards the whole next datagram (SOCK_DGRAM semantics) instead of failing.
func TestHandler_ReadNextEmptyBuffer(t *testing.T) {
	var h Handler
	err := h.Configure(ConnConfig{
		RxBuf:       make([]byte, 64),
		TxBuf:       make([]byte, 64),
		RxQueueSize: 4,
		TxQueueSize: 4,
		MTU:         ethernet.MaxMTU,
	})
	if err != nil {
		t.Fatal(err)
	} else if err = h.SetPorts(1234, 8080); err != nil {
		t.Fatal(err)
	}
	for _, msg := range []string{"first", "second"} {
		if err := h.Recv(makeUDPFrame(8080, 1234, []byte(msg))); err != nil {
			t.Fatal(err)
		}
	}
	n, err := h.ReadNext(nil)
	if n != 0 || err != nil {
		t.Fatalf("ReadNext(nil)=(%d,%v), want 0,nil", n, err)
	}
	var buf [16]byte
	n, err = h.ReadNext(buf[:])
	if err != nil || string(buf[:n]) != "second" {
		t.Fatalf("ReadNext=(%q,%v), want \"second\",nil: first datagram not discarded", buf[:n], err)
	}
}
