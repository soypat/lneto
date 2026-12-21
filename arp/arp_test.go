package arp

import (
	"bytes"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
)

func TestHandler(t *testing.T) {
	var c1, c2 Handler
	err := c1.Reset(HandlerConfig{
		HardwareAddr: []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00},
		ProtocolAddr: []byte{192, 168, 1, 1},
		MaxQueries:   1,
		MaxPending:   1,
		HardwareType: 1,
		ProtocolType: ethernet.TypeIPv4,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = c2.Reset(HandlerConfig{
		HardwareAddr: []byte{0xc0, 0xff, 0xee, 0xc0, 0xff, 0xee},
		ProtocolAddr: []byte{192, 168, 1, 2},
		MaxQueries:   1,
		MaxPending:   1,
		HardwareType: 1,
		ProtocolType: ethernet.TypeIPv4,
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf, discard [64]byte
	n, err := c1.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal("error on should be nop send:", err)
	} else if n > 0 {
		t.Fatal("should not send if no query")
	}
	n, err = c2.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal("error on should be nop send:", err)
	} else if n > 0 {
		t.Fatal("should not send if no query")
	}

	// Perform ARP exchange.
	expectHWAddr := c2.ourHWAddr[:]
	queryAddr := c2.ourProtoAddr
	err = c1.StartQuery(queryAddr, false)
	if err != nil {
		t.Fatal(err)
	}
	n, err = c1.Encapsulate(buf[:], -1, 0) // Send Request.
	if err != nil {
		t.Fatal(err)
	} else if n == 0 {
		t.Fatal("expected send of data after first query")
	}
	validateARP(t, buf[:])
	err = c2.Demux(buf[:n], 0) // Receive request.
	if err != nil {
		t.Fatal(err)
	}

	n, err = c2.Encapsulate(buf[:], -1, 0) //  Send response.
	if err != nil {
		t.Fatal(err)
	} else if n == 0 {
		t.Fatal("got no response to request")
	}
	validateARP(t, buf[:])
	n, err = c2.Encapsulate(discard[:], -1, 0) // Double tap check, should send nothing.
	if err != nil {
		t.Fatal("double tap send error:", err)
	} else if n > 0 {
		t.Fatal("wanted no data sent after response sent")
	}

	err = c1.Demux(buf[:], 0) // Receive response.
	if err != nil {
		t.Fatal(err)
	}
	hwaddr, err := c1.CacheLookup(queryAddr)
	if err != nil {
		t.Fatal("expected query result:", err)
	} else if !bytes.Equal(hwaddr, expectHWAddr) {
		t.Fatalf("expected to get hwaddr %x!=%x", hwaddr, expectHWAddr)
	}
	n, err = c1.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	} else if n > 0 {
		t.Fatal("expected no data")
	}
	n, err = c2.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	} else if n > 0 {
		t.Fatal("expected no data")
	}
}

func validateARP(t *testing.T, buf []byte) {
	t.Helper()
	afrm, err := NewFrame(buf)
	if err != nil {
		t.Error(err)
		return
	}
	var vld lneto.Validator
	afrm.ValidateSize(&vld)
	if vld.HasError() {
		t.Errorf("invalid arp: %s", vld.ErrPop())
	} else if err := vld.ErrPop(); err != nil {
		panic("unreachable: " + err.Error())
	}
}

// TestHandler_StartQueryAgain checks starting a query again while unanswered retries it, leaving other queries be.
func TestHandler_StartQueryAgain(t *testing.T) {
	ours, host, other := []byte{192, 168, 1, 1}, []byte{192, 168, 1, 2}, []byte{192, 168, 1, 3}
	hostHW := []byte{0xc0, 0xff, 0xee, 0xc0, 0xff, 0xee}
	tests := []struct {
		name          string
		callbacks     []bool // Of the successive queries of host.
		wantCallbacks int    // On reply.
	}{
		{name: "none with callback", callbacks: []bool{false, false, false}},
		{name: "last with callback", callbacks: []bool{false, false, true}, wantCallbacks: 1},
		{name: "first with callback", callbacks: []bool{true, false, false}, wantCallbacks: 1},
		{name: "all with callback", callbacks: []bool{true, true, true}, wantCallbacks: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := HandlerConfig{
				HardwareAddr: []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00}, ProtocolAddr: ours,
				MaxQueries: 1, MaxPending: 1, HardwareType: 1, ProtocolType: ethernet.TypeIPv4,
			}
			var h, peer Handler
			if err := h.Reset(cfg); err != nil {
				t.Fatal(err)
			}
			cfg.HardwareAddr, cfg.ProtocolAddr = hostHW, host
			if err := peer.Reset(cfg); err != nil {
				t.Fatal(err)
			}
			callbacks := 0
			h.SetOnResolveCallback(func(hw, proto []byte) {
				callbacks++
				if !bytes.Equal(hw, hostHW) || !bytes.Equal(proto, host) {
					t.Errorf("resolved %v to %x, want %v to %x", proto, hw, host, hostHW)
				}
			})
			// send returns the only frame h has to send.
			send := func(h *Handler) []byte {
				t.Helper()
				var buf, silent [64]byte
				n, err := h.Encapsulate(buf[:], -1, 0)
				if err != nil || n == 0 {
					t.Fatalf("nothing sent, err=%v", err)
				} else if n, err := h.Encapsulate(silent[:], -1, 0); n != 0 || err != nil {
					t.Fatalf("sent twice, err=%v", err)
				}
				return buf[:n]
			}
			if err := h.StartQuery(other, false); err != nil {
				t.Fatal(err)
			}
			send(&h)
			var query []byte
			for _, callback := range tc.callbacks {
				if err := h.StartQuery(host, callback); err != nil {
					t.Fatal(err)
				}
				query = send(&h) // All but the last are lost.
			}
			err := peer.Demux(query, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err = h.Demux(send(&peer), 0); err != nil {
				t.Fatal(err)
			}
			if callbacks != tc.wantCallbacks {
				t.Errorf("got %d callbacks, want %d", callbacks, tc.wantCallbacks)
			}
			if hw, err := h.CacheLookup(host); err != nil || !bytes.Equal(hw, hostHW) {
				t.Errorf("got hardware address %x err=%v, want %x", hw, err, hostHW)
			}
			if err = h.CacheRemove(other); err != nil {
				t.Error("other query was dropped:", err)
			}
		})
	}
}
