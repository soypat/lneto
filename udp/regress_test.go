package udp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
)

// TestConn_Regressions covers bugs of the former split Handler/muxHandler implementations.
func TestConn_Regressions(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, conn *Conn) string // returns failure description or "".
	}{
		{
			name: "connected-drops-spoofed-source-ip",
			run: func(t *testing.T, conn *Conn) string {
				spoof := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 99}), testRemote4.Port())
				carrier, off := makeIPUDP(spoof, testLocal4, []byte("spoof"))
				conn.Demux(carrier, off)
				if conn.BufferedInput() != 0 {
					return "datagram from non-connected source IP was queued"
				}
				return ""
			},
		},
		{
			name: "reopen-after-close",
			run: func(t *testing.T, conn *Conn) string {
				conn.Close()
				if err := conn.Open(testLocal4, testRemote4); err != nil {
					return "reopen: " + err.Error()
				}
				if _, err := conn.Write([]byte("x")); err != nil {
					return "write after reopen: " + err.Error()
				}
				return ""
			},
		},
		{
			name: "close-flushes-queued-tx",
			run: func(t *testing.T, conn *Conn) string {
				if _, err := conn.Write([]byte("bye")); err != nil {
					return err.Error()
				}
				conn.Close()
				var buf [64]byte
				n, _ := conn.Encapsulate(buf[:], -1, 0)
				if n == 0 {
					return "datagram written before Close never sent"
				}
				return ""
			},
		},
		{
			name: "read-returns-empty-datagram",
			run: func(t *testing.T, conn *Conn) string {
				for _, p := range []string{"", "x"} {
					if err := conn.Demux(makeUDPFrame(testRemote4.Port(), testLocal4.Port(), []byte(p)), 0); err != nil {
						return err.Error()
					}
				}
				conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				var buf [8]byte
				n, err := conn.Read(buf[:])
				if n != 0 || err != nil {
					return "first Read did not return empty datagram: got " + string(buf[:n])
				}
				return ""
			},
		},
		{
			name: "oversized-for-carrier-does-not-stall-queue",
			run: func(t *testing.T, conn *Conn) string {
				const carrier = 32
				for _, p := range [][]byte{make([]byte, carrier), []byte("small")} {
					if _, err := conn.Write(p); err != nil {
						return err.Error()
					}
				}
				var buf [carrier]byte
				conn.Encapsulate(buf[:], -1, 0) // Too large: must not wedge queue.
				n, _ := conn.Encapsulate(buf[:], -1, 0)
				if n != sizeHeader+len("small") {
					return "datagram behind oversized one never sent"
				}
				return ""
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var conn Conn
			err := conn.Configure(Config{
				RxBuf:       make([]byte, 256),
				TxBuf:       make([]byte, 256),
				RxQueueSize: 4,
				TxQueueSize: 4,
				RWBackoff:   backoffYield,
				MTU:         ethernet.MaxMTU,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = conn.Open(testLocal4, testRemote4); err != nil {
				t.Fatal(err)
			}
			if msg := tc.run(t, &conn); msg != "" {
				t.Error(msg)
			}
		})
	}
}

// TestConn_WriteToLargerThanTxBuf checks WriteTo fails right away on a datagram that can never fit instead of retrying.
func TestConn_WriteToLargerThanTxBuf(t *testing.T) {
	var conn Conn
	err := conn.Configure(Config{
		RxBuf:       make([]byte, 64),
		TxBuf:       make([]byte, 64),
		RxQueueSize: 2,
		TxQueueSize: 2,
		RWBackoff:   backoffYield,
		MTU:         ethernet.MaxMTU,
	})
	if err != nil {
		t.Fatal(err)
	} else if err = conn.Open(testLocal4, netip.AddrPort{}); err != nil {
		t.Fatal(err)
	}
	conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = conn.WriteTo(make([]byte, 65), testRemote4)
	if err != lneto.ErrShortBuffer {
		t.Fatalf("WriteTo(len>TxBuf) err=%v, want %v", err, lneto.ErrShortBuffer)
	}
}
