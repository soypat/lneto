package xnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/udp"
)

func newTestUDPPool(t testing.TB, stack *StackAsync, cfg UDPPoolConfig) *UDPPool {
	t.Helper()
	setIfZero(&cfg.PoolSize, 1)
	setIfZero(&cfg.ClosingTimeout, 10*time.Second)
	if cfg.NewBackoff == nil {
		cfg.NewBackoff = newBackoffYield
	}
	pool, err := stack.NewUDPPool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestNewUDPPoolConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     UDPPoolConfig
		wantErr error
	}{
		{name: "ok", cfg: UDPPoolConfig{PoolSize: 2, ClosingTimeout: time.Second, NewBackoff: newBackoffYield}},
		{name: "zero-closing-timeout", cfg: UDPPoolConfig{PoolSize: 2, NewBackoff: newBackoffYield}, wantErr: lneto.ErrInvalidConfig},
		{name: "no-backoff", cfg: UDPPoolConfig{PoolSize: 2, ClosingTimeout: time.Second}, wantErr: lneto.ErrMissingHALConfig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stack := newTestStack(t, "s1", 1, ethernet.MaxMTU, 1, 1)
			_, err := stack.NewUDPPool(tc.cfg)
			if err != tc.wantErr {
				t.Fatalf("NewUDPPool err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

type udpPoolOp uint8

const (
	uopGet    udpPoolOp = iota // GetUDP, compared against step wantErr.
	uopPut                     // PutUDP the last lent conn.
	uopOpen                    // Open connected conn.
	uopWrite                   // Queue a datagram.
	uopClose                   // Close conn.
	uopDrain                   // Send queued datagrams.
	uopAbort                   // Abort conn.
	uopExpire                  // Advance clock past pool timeouts and CheckTimeouts.
)

type udpPoolStep struct {
	op      udpPoolOp
	wantErr error
}

func TestUDPPoolLending(t *testing.T) {
	tests := []struct {
		name         string
		steps        []udpPoolStep
		wantAcquired int
	}{
		{
			name:         "put fresh frees slot",
			steps:        []udpPoolStep{{op: uopGet}, {op: uopPut}, {op: uopGet}},
			wantAcquired: 1,
		},
		{
			name:         "owned conn never reclaimed",
			steps:        []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopAbort}, {op: uopGet, wantErr: lneto.ErrExhausted}},
			wantAcquired: 1,
		},
		{
			name:         "returned open conn not lent",
			steps:        []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopPut}, {op: uopGet, wantErr: lneto.ErrExhausted}},
			wantAcquired: 1,
		},
		{
			name:         "returned closed conn lent",
			steps:        []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopPut}, {op: uopClose}, {op: uopGet}},
			wantAcquired: 1,
		},
		{
			name: "closed conn with unsent datagram lent once drained",
			steps: []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopWrite}, {op: uopPut}, {op: uopClose},
				{op: uopGet, wantErr: lneto.ErrExhausted}, {op: uopDrain}, {op: uopGet}},
			wantAcquired: 1,
		},
		{
			name: "closing timeout aborts conn with unsent datagram",
			steps: []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopWrite}, {op: uopPut}, {op: uopClose},
				{op: uopGet, wantErr: lneto.ErrExhausted}, {op: uopExpire}},
			wantAcquired: 0,
		},
		{
			name: "closing timeout counts from first sight",
			steps: []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopWrite}, {op: uopPut}, {op: uopClose},
				{op: uopExpire}, {op: uopGet, wantErr: lneto.ErrExhausted}, {op: uopExpire}, {op: uopGet}},
			wantAcquired: 1,
		},
		{
			name:         "timeout spares open conn",
			steps:        []udpPoolStep{{op: uopGet}, {op: uopOpen}, {op: uopWrite}, {op: uopPut}, {op: uopExpire}, {op: uopExpire}, {op: uopGet, wantErr: lneto.ErrExhausted}},
			wantAcquired: 1,
		},
	}
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 53)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var now atomic.Int64
			now.Store(int64(time.Hour))
			stack := newTestStackClock(t, "s1", 1, ethernet.MaxMTU, 1, 1, now.Load)
			const userData = "ud"
			pool := newTestUDPPool(t, stack, UDPPoolConfig{NewUserData: func() any { return userData }})
			laddr := netip.AddrPortFrom(netip.AddrFrom4(stack.Addr4()), 1234)
			var conn *udp.Conn
			for i, step := range tt.steps {
				var err error
				switch step.op {
				case uopGet:
					got, ud, err := pool.GetUDP(laddr, raddr)
					if err != step.wantErr {
						t.Fatalf("step %d GetUDP: got err %v, want %v", i, err, step.wantErr)
					} else if err == nil {
						if ud != userData || got.IsOpen() || !got.IsRecyclable() || got.BufferedOutput() != 0 {
							t.Fatalf("step %d GetUDP: lent conn not aborted or bad user data %v", i, ud)
						}
						conn = got
					}
					continue
				case uopPut:
					pool.PutUDP(conn)
				case uopOpen:
					err = conn.Open(laddr, raddr)
				case uopWrite:
					_, err = conn.Write([]byte("x"))
				case uopClose:
					err = conn.Close()
				case uopDrain:
					var buf [64]byte
					_, err = conn.Encapsulate(buf[:], -1, 0)
				case uopAbort:
					conn.Abort()
				case uopExpire:
					now.Add(int64(time.Hour))
					pool.CheckTimeouts()
				}
				if err != nil {
					t.Fatalf("step %d op %d: %v", i, step.op, err)
				}
			}
			if got := pool.NumberOfAcquired(); got != tt.wantAcquired {
				t.Errorf("pool acquired: got %d, want %d", got, tt.wantAcquired)
			}
		})
	}
}

// UDP sockets are lent by the pool and reused once closed and their datagrams sent; handles to the
// former socket then fail.
func TestStackGoUDPReusesClosedConn(t *testing.T) {
	sv, cl := newUDPTestPair(t, 99)
	sg := sv.StackBlocking(backoffYield).StackGo(StackGoConfig{
		UDPPool:     newTestUDPPool(t, sv, UDPPoolConfig{PoolSize: 1}),
		DialTimeout: 20 * time.Millisecond,
	})
	raddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 9200)
	dial := func() (net.Conn, error) {
		sock, err := sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, netip.AddrPort{}, raddr)
		if err != nil {
			return nil, err
		}
		return sock.(net.Conn), nil
	}
	c1, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c1.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	if err = c1.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = dial(); !errors.Is(err, lneto.ErrExhausted) {
		t.Fatalf("dial while closed conn holds unsent datagram: got err %v, want %v", err, lneto.ErrExhausted)
	}
	var buf [ethernet.MaxMTU + ethernet.MaxOverheadSize]byte
	if n, err := sv.EgressEthernet(buf[:]); err != nil || n == 0 {
		t.Fatalf("datagram written before Close not sent: n=%d err=%v", n, err)
	}
	c2, err := dial()
	if err != nil {
		t.Fatal("dial after closed conn drained:", err)
	}
	defer c2.Close()
	h1, h2 := lnetoUDPConn(c1), lnetoUDPConn(c2)
	if h1.Conn() != h2.Conn() {
		t.Error("second dial did not reuse first dial's udp.Conn")
	}
	if n, err := c1.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write on closed recycled conn: n=%d err=%v, want %v", n, err, net.ErrClosed)
	}
	if err := c1.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Close on recycled conn: err=%v, want %v", err, net.ErrClosed)
	} else if !h2.IsValid() {
		t.Error("stale Close ended reused conn")
	}
}

// Dialed UDP conns write only to their remote, listening ones to any address.
func TestStackGoUDPAdapter(t *testing.T) {
	sv, cl := newUDPTestPair(t, 7)
	sg := sv.StackBlocking(backoffYield).StackGo(StackGoConfig{
		UDPPool:     newTestUDPPool(t, sv, UDPPoolConfig{PoolSize: 2}),
		DialTimeout: 20 * time.Millisecond,
	})
	raddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 9300)
	other := &net.UDPAddr{IP: net.IPv4(10, 1, 0, 9), Port: 9}
	sock, err := sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, netip.AddrPort{}, raddr)
	if err != nil {
		t.Fatal(err)
	}
	dialed := sock.(udpconn)
	defer dialed.Close()
	if dialed.RemoteAddr().String() != raddr.String() {
		t.Errorf("dialed RemoteAddr()=%v, want %v", dialed.RemoteAddr(), raddr)
	}
	if _, err = dialed.WriteTo([]byte("x"), other); !errors.Is(err, lneto.ErrMismatch) {
		t.Errorf("dialed WriteTo other: err=%v, want %v", err, lneto.ErrMismatch)
	}
	laddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), 9301)
	sock, err = sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, laddr, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	listen := sock.(udpconn)
	defer listen.Close()
	if listen.RemoteAddr() != nil {
		t.Errorf("listen RemoteAddr()=%v, want nil", listen.RemoteAddr())
	}
	if listen.LocalAddr().String() != laddr.String() {
		t.Errorf("listen LocalAddr()=%v, want %v", listen.LocalAddr(), laddr)
	}
	if _, err = listen.Write([]byte("x")); !errors.Is(err, lneto.ErrZeroDestination) {
		t.Errorf("listen Write: err=%v, want %v", err, lneto.ErrZeroDestination)
	}
	// 16 byte form of IPv4 address must be sent over IPv4.
	if _, err = listen.WriteTo([]byte("x"), other); err != nil {
		t.Errorf("listen WriteTo IPv4 in 16 byte form: %v", err)
	}
	if _, err = sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, netip.AddrPort{}, raddr); !errors.Is(err, lneto.ErrExhausted) {
		t.Errorf("socket from exhausted pool: err=%v, want %v", err, lneto.ErrExhausted)
	}
}

func TestStackGoUDPUnsupportedWithoutPool(t *testing.T) {
	sv, cl := newUDPTestPair(t, 3)
	sg := sv.StackBlocking(backoffYield).StackGo(StackGoConfig{})
	raddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 9400)
	_, err := sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, netip.AddrPort{}, raddr)
	if !errors.Is(err, lneto.ErrUnsupported) {
		t.Fatalf("UDP socket without pool: err=%v, want %v", err, lneto.ErrUnsupported)
	}
}

func lnetoUDPConn(c net.Conn) udp.ConnHandle {
	return c.(interface{ LnetoConn() udp.ConnHandle }).LnetoConn()
}
