package tcp

import (
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
)

func newConfiguredConn(t *testing.T) *Conn {
	t.Helper()
	var conn Conn
	err := conn.Configure(ConnConfig{
		RxBuf:             make([]byte, 512),
		TxBuf:             make([]byte, 512),
		TxPacketQueueSize: 4,
		RWBackoff:         backoffYield,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &conn
}

// TestConn_SetDeadlines_Closed checks each deadline setter fails on a conn that
// is not open.
func TestConn_SetDeadlines_Closed(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*Conn, time.Time) error
	}{
		{name: "SetDeadline", set: (*Conn).SetDeadline},
		{name: "SetReadDeadline", set: (*Conn).SetReadDeadline},
		{name: "SetWriteDeadline", set: (*Conn).SetWriteDeadline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newConfiguredConn(t)
			err := tc.set(conn, time.Now().Add(time.Second))
			if err == nil {
				t.Fatal(tc.name + " on closed conn should fail")
			}
		})
	}
}

func TestConn_OpenActive_InvalidAddr(t *testing.T) {
	conn := newConfiguredConn(t)
	err := conn.OpenActive(1234, netip.AddrPort{}, 100)
	if err == nil {
		t.Fatal("OpenActive with invalid addr should fail")
	}
}

func TestConn_OpenListen(t *testing.T) {
	conn := newConfiguredConn(t)
	err := conn.OpenListen(8080, 100)
	if err != nil {
		t.Fatal(err)
	}
	if conn.State() != StateListen {
		t.Fatalf("expected StateListen, got %s", conn.State())
	}
	if conn.LocalPort() != 8080 {
		t.Fatalf("expected port 8080, got %d", conn.LocalPort())
	}
}

func TestConn_Close_Abort(t *testing.T) {
	conn := newConfiguredConn(t)
	err := conn.OpenListen(8080, 100)
	if err != nil {
		t.Fatal(err)
	}
	conn.Abort()
	if conn.State() != StateClosed {
		t.Fatalf("expected StateClosed after Abort, got %s", conn.State())
	}
}

func TestConn_ReadWrite_Closed(t *testing.T) {
	conn := newConfiguredConn(t)
	_, err := conn.Write([]byte("hello"))
	if err == nil {
		t.Fatal("Write on closed conn should fail")
	}
	buf := make([]byte, 64)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatal("Read on closed conn should fail")
	}
}

func TestConn_Flush_Closed(t *testing.T) {
	conn := newConfiguredConn(t)
	err := conn.Flush()
	if err == nil {
		t.Fatal("Flush on closed conn should fail")
	}
}

func TestConn_BufferedUnsent(t *testing.T) {
	conn := newConfiguredConn(t)
	if conn.BufferedUnsent() != 0 {
		t.Fatalf("expected 0, got %d", conn.BufferedUnsent())
	}
}

func TestConn_InternalHandler(t *testing.T) {
	conn := newConfiguredConn(t)
	h := conn.InternalHandler()
	if h == nil {
		t.Fatal("InternalHandler returned nil")
	}
}

func TestConn_Configure_Twice(t *testing.T) {
	conn := newConfiguredConn(t)
	err := conn.Configure(ConnConfig{
		RxBuf:             make([]byte, 1024),
		TxBuf:             make([]byte, 1024),
		TxPacketQueueSize: 8,
		RWBackoff:         backoffYield,
	})
	if err != nil {
		t.Fatalf("reconfigure should succeed: %v", err)
	}
}

func TestConn_OpenActive_IPv6(t *testing.T) {
	conn := newConfiguredConn(t)
	addr6 := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	remote := netip.AddrPortFrom(addr6, 443)
	err := conn.OpenActive(1234, remote, 200)
	if err != nil {
		t.Fatal(err)
	}
	raddr := conn.RemoteAddr()
	if len(raddr) != 16 {
		t.Fatalf("expected 16-byte remote addr, got %d", len(raddr))
	}
}

func TestConn_Protocol(t *testing.T) {
	var conn Conn
	if conn.Protocol() != 6 { // TCP protocol number
		t.Fatalf("expected protocol 6, got %d", conn.Protocol())
	}
}

func TestConn_ImplementsNetConn(t *testing.T) {
	conn := newConfiguredConn(t)
	var _ interface {
		SetDeadline(time.Time) error
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
		Read([]byte) (int, error)
		Write([]byte) (int, error)
		Close() error
	} = conn
	_ = net.ErrClosed
}

// A Pinned handle must not operate on the connection its Conn is reopened for.
func TestConn_PinnedStaleAfterReopen(t *testing.T) {
	conn := newConfiguredConn(t)
	raddrOld := netip.MustParseAddrPort("10.0.0.1:80")
	if err := conn.OpenActive(1234, raddrOld, 100); err != nil {
		t.Fatal(err)
	}
	stale := conn.HandleWith(nil)
	if got := stale.RemoteAddrPort(); got != raddrOld {
		t.Fatalf("pinned RemoteAddrPort=%v, want %v", got, raddrOld)
	} else if !stale.IsValid() {
		t.Fatal("pinned handle invalid before reopen")
	}
	conn.Abort()
	// Reopen in LISTEN, which is not a closed state: stale handle must fail on handle mismatch alone.
	if err := conn.OpenListen(1235, 200); err != nil {
		t.Fatal(err)
	}

	var buf [8]byte
	deadline := time.Now().Add(time.Hour)
	for name, fn := range map[string]func() error{
		"Write":            func() error { _, err := stale.Write([]byte("x")); return err },
		"Read":             func() error { _, err := stale.Read(buf[:]); return err },
		"ReadDiscard":      func() error { _, err := stale.ReadDiscard(1); return err },
		"BufferedData":     func() error { _, _, err := stale.BufferedData(); return err },
		"WaitInput":        func() error { return stale.WaitInput(1) },
		"Flush":            stale.Flush,
		"CloseRead":        stale.CloseRead,
		"Close":            stale.Close,
		"SetDeadline":      func() error { return stale.SetDeadline(deadline) },
		"SetReadDeadline":  func() error { return stale.SetReadDeadline(deadline) },
		"SetWriteDeadline": func() error { return stale.SetWriteDeadline(deadline) },
	} {
		if err := fn(); err != net.ErrClosed {
			t.Errorf("stale %s: got err %v, want net.ErrClosed", name, err)
		}
	}
	if got := stale.LocalPort(); got != 0 {
		t.Errorf("stale LocalPort=%d, want 0", got)
	}
	if got := stale.RemoteAddrPort(); got.IsValid() {
		t.Errorf("stale RemoteAddrPort=%v, want zero value", got)
	}
	if stale.IsValid() {
		t.Error("stale handle valid after reopen")
	} else if initial, current := stale.Generation(); current == nil || current.Load() == initial {
		t.Error("stale handle generation valid after reopen")
	}

	// New connection is untouched by the stale handle.
	if st := conn.State(); st != StateListen {
		t.Fatalf("new connection state %s, want %s", st, StateListen)
	}
	fresh := conn.HandleWith(nil)
	if err := fresh.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := fresh.LocalPort(); got != 1235 {
		t.Errorf("fresh LocalPort=%d, want 1235", got)
	} else if !fresh.IsValid() {
		t.Error("fresh handle invalid")
	} else if initial, current := fresh.Generation(); current.Load() != initial {
		t.Error("fresh handle generation invalid")
	} else if staleInitial, staleCurrent := stale.Generation(); staleCurrent != current || staleInitial == initial {
		t.Error("stale and fresh handles must share the counter, at different generations")
	}
	if _, current := (ConnHandle{}).Generation(); current != nil {
		t.Error("zero ConnHandle has a generation counter: a Transport over it would never go stale")
	}
}

// TestConn_WaitInput waits via ConnHandle on input the peer sends before or during the wait, then consumes it zero-copy.
func TestConn_WaitInput(t *testing.T) {
	const sizeRx = 512
	// transport is the stream shape tlsauto runs over.
	type transport interface {
		lneto.ReaderBuffered
		WaitInput(n int) error
		Generation() (initial uint32, current *atomic.Uint32)
		io.Writer
		io.Closer
		SetDeadline(t time.Time) error
		SetReadDeadline(t time.Time) error
		SetWriteDeadline(t time.Time) error
	}
	wrapping := strings.Repeat("0123456789", 30)
	tests := []struct {
		name      string
		unopened  bool
		consumed  int    // sent by peer and discarded before data, offsetting the ring.
		data      string // sent by peer before WaitInput.
		late      string // sent by peer while WaitInput blocks.
		fin       bool   // peer closes after sending.
		expired   bool   // read deadline already passed.
		closeRead bool
		abort     bool
		n         int
		wantErr   error
		linearize bool // LinearizeInput moves data wrapped around the ring.
	}{
		{name: "buffered", data: "hello", n: 5},
		{name: "partial consume", data: "hello", n: 3},
		{name: "zero", n: 0},
		{name: "wraps ring", consumed: 400, data: wrapping, n: len(wrapping), linearize: true},
		{name: "arrives while waiting", late: "hello", n: 5},
		{name: "completes while waiting", data: "hel", late: "lo", n: 5},
		{name: "exceeds buffer", data: "hello", n: sizeRx + 1, wantErr: lneto.ErrBufferFull},
		{name: "exceeds buffer, peer closed", data: "hello", fin: true, n: sizeRx + 1, wantErr: io.EOF},
		{name: "peer closed short", data: "hel", fin: true, n: 5, wantErr: io.EOF},
		{name: "peer closes while waiting", data: "hel", late: "l", fin: true, n: 5, wantErr: io.EOF},
		{name: "peer closed after enough", data: "hello", fin: true, n: 5},
		{name: "deadline", expired: true, n: 1, wantErr: os.ErrDeadlineExceeded},
		{name: "deadline buffered", data: "hello", expired: true, n: 5},
		{name: "CloseRead", data: "hello", closeRead: true, n: 5, wantErr: io.EOF},
		{name: "abort", data: "hello", abort: true, n: 5, wantErr: net.ErrClosed},
		{name: "never opened", unopened: true, n: 1, wantErr: net.ErrClosed},
	}
	if _, ok := any(&Conn{}).(lneto.ReaderBuffered); ok {
		t.Fatal("Conn follows reuse so its views can not be checked: only ConnHandle may be lneto.ReaderBuffered")
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var conn Conn
			var late func() // Run by backoff: peer sends while WaitInput blocks.
			err := conn.Configure(ConnConfig{
				RxBuf:             make([]byte, sizeRx),
				TxBuf:             make([]byte, sizeRx),
				TxPacketQueueSize: 4,
				RWBackoff: func(uint) time.Duration {
					if late != nil {
						late()
						late = nil
					}
					return lneto.BackoffFlagGosched
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			server := conn.InternalHandler()
			client := newHandler(t, ethernet.MaxMTU, 3)
			var buf [ethernet.MaxMTU]byte
			send := func(data string, fin bool) {
				if data != "" {
					if _, err := client.Write([]byte(data)); err != nil {
						t.Fatal(err)
					}
				}
				if fin {
					if err := client.Close(); err != nil {
						t.Fatal(err)
					}
				}
				pumpHandlers(t, client, server, buf[:])
			}
			if !tt.unopened {
				setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
				establish(t, client, server, buf[:])
				deadline := time.Now().Add(time.Second) // Bounds a hung WaitInput.
				if tt.expired {
					deadline = time.Now().Add(-time.Second)
				}
				if err = conn.SetReadDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				send(strings.Repeat("x", tt.consumed), false)
				if n, err := server.ReadDiscard(tt.consumed); n != tt.consumed || err != nil {
					t.Fatalf("ReadDiscard(%d)=%d,%v", tt.consumed, n, err)
				}
				if tt.late == "" {
					send(tt.data, tt.fin)
				} else {
					send(tt.data, false)
					late = func() { send(tt.late, tt.fin) }
				}
			}
			var tr transport = conn.HandleWith(nil)
			if tt.closeRead {
				conn.CloseRead()
			} else if tt.abort {
				conn.Abort()
			}

			err = tr.WaitInput(tt.n)
			if err != tt.wantErr {
				t.Fatalf("WaitInput(%d)=%v, want %v", tt.n, err, tt.wantErr)
			} else if tr.SizeInput() != sizeRx {
				t.Fatalf("SizeInput=%d, want %d", tr.SizeInput(), sizeRx)
			} else if initial, current := tr.Generation(); (current.Load() == initial) == tt.abort {
				t.Fatalf("generation valid=%v, want %v: only reset invalidates views", tt.abort, !tt.abort)
			} else if err != nil {
				return
			}
			all := tt.data + tt.late
			if moved := tr.LinearizeInput(); moved != tt.linearize {
				t.Fatalf("LinearizeInput=%v, want %v", moved, tt.linearize)
			}
			d0, d1, err := tr.BufferedData()
			if err != nil || len(d1) != 0 || string(d0) != all {
				t.Fatalf("BufferedData=%q+%q,%v want %q,nil", d0, d1, err, all)
			} else if n, err := tr.ReadDiscard(tt.n); n != tt.n || err != nil {
				t.Fatalf("ReadDiscard(%d)=%d,%v", tt.n, n, err)
			}
			d0, d1, _ = tr.BufferedData()
			if string(d0)+string(d1) != all[tt.n:] {
				t.Fatalf("after ReadDiscard: %q+%q, want %q", d0, d1, all[tt.n:])
			}
		})
	}
}

func backoffYield(consecutiveBackoffs uint) time.Duration {
	return lneto.BackoffFlagGosched
}

// TestConn_ListenAfterRSTInSynReceived verifies that a listener returned to LISTEN
// by a RST forgets the address of that peer and accepts a SYN from another host.
func TestConn_ListenAfterRSTInSynReceived(t *testing.T) {
	const port = 80
	const ipLen = 20
	server := newConfiguredConn(t)
	if err := server.OpenListen(port, 100); err != nil {
		t.Fatal(err)
	}
	// recv delivers a lone TCP header from host 10.0.0.<host>.
	recv := func(host byte, srcPort uint16, seg Segment) error {
		var buf [ipLen + sizeHeaderTCP]byte
		ifrm, err := ipv4.NewFrame(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		ifrm.SetVersionAndIHL(4, ipLen/4)
		ifrm.SetTotalLength(uint16(len(buf)))
		ifrm.SetProtocol(lneto.IPProtoTCP)
		*ifrm.SourceAddr() = [4]byte{10, 0, 0, host}
		*ifrm.DestinationAddr() = [4]byte{10, 0, 0, 1}
		tfrm, err := NewFrame(buf[ipLen:])
		if err != nil {
			t.Fatal(err)
		}
		tfrm.SetSourcePort(srcPort)
		tfrm.SetDestinationPort(port)
		tfrm.SetSegment(seg, sizeHeaderTCP/4)
		return server.Demux(buf[:], ipLen)
	}
	if err := recv(2, 1000, Segment{SEQ: 500, WND: 512, Flags: FlagSYN}); err != nil {
		t.Fatal("first SYN:", err)
	}
	if err := recv(2, 1000, Segment{SEQ: 501, Flags: FlagRST}); !IsDroppedErr(err) {
		t.Fatal("want dropped segment on RST, got:", err)
	}
	if server.State() != StateListen {
		t.Fatal("want LISTEN after RST, got:", server.State())
	}
	if err := recv(3, 1001, Segment{SEQ: 900, WND: 512, Flags: FlagSYN}); err != nil {
		t.Fatal("SYN of another host:", err)
	}
	if server.State() != StateSynRcvd || server.RemotePort() != 1001 {
		t.Fatalf("want SYN-RECEIVED with remote port 1001, got %s with %d", server.State(), server.RemotePort())
	}
}
