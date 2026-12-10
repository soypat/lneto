package xnet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/tcp"
)

// Dialed conns are lent by the pool and reused once the user closed them and they ended.
func TestStackGoDialReusesClosedConn(t *testing.T) {
	sv, cl, l, raddr := newDialPoolStacks(t)
	sg := newTestStackGo(cl, 1, time.Second, 1)
	tst := testerFrom(t, ethernet.MaxMTU)
	const lim = 16

	c1, err := dialPumped(t, sg, cl, sv, raddr)
	if err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)
	svc1, err := l.TryAccept()
	if err != nil {
		t.Fatal(err)
	}
	c1.Close()
	tst.ensureQuiesce(cl, sv, lim)
	svc1.Close()
	svc1.CloseRead()
	tst.ensureQuiesce(cl, sv, lim)

	c2, err := dialPumped(t, sg, cl, sv, raddr)
	if err != nil {
		t.Fatal("second dial with pool of 1 after first conn ended:", err)
	}
	if lnetoConn(c1).Conn() != lnetoConn(c2).Conn() {
		t.Error("second dial did not reuse first dial's tcp.Conn")
	}
	if n, err := c1.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write on ended dialed conn: n=%d err=%v, want %v", n, err, net.ErrClosed)
	}
}

// A dialed conn half-closed by the user keeps unread data until the user releases it:
// its pool slot must not be lent to the next dial before that.
func TestStackGoDialKeepsHalfClosedConnReadable(t *testing.T) {
	const data = "8 bytes!"
	sv, cl, l, raddr := newDialPoolStacks(t)
	// Pool closing timeout (test default) well past dial timeout: c1 is not aborted while held.
	sg := cl.StackBlocking(backoffYield).StackGo(StackGoConfig{
		TCPPool:        newTestTCPPool(t, cl, TCPPoolConfig{PoolSize: 1}),
		DialTimeout:    100 * time.Millisecond,
		TCPDialRetries: 1,
	})
	tst := testerFrom(t, ethernet.MaxMTU)
	const lim = 16

	c1, err := dialPumped(t, sg, cl, sv, raddr)
	if err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)
	svc1, err := l.TryAccept()
	if err != nil {
		t.Fatal(err)
	}
	if err = c1.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)
	if _, err = svc1.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	svc1.Close()
	svc1.CloseRead()
	tst.ensureQuiesce(cl, sv, lim)

	if _, err = dialPumped(t, sg, cl, sv, raddr); !errors.Is(err, lneto.ErrExhausted) {
		t.Fatalf("dial while only pool conn holds unread data: got err %v, want %v", err, lneto.ErrExhausted)
	}
	got, err := io.ReadAll(c1)
	if err != nil || string(got) != data {
		t.Fatalf("read half-closed conn after competing dial: got %q, %v; want %q", got, err, data)
	}
	c1.Close()
	if _, err = dialPumped(t, sg, cl, sv, raddr); err != nil {
		t.Fatal("dial after user released conn:", err)
	}
}

type poolOp uint8

const (
	opGet       poolOp = iota // GetTCP, compared against step wantErr.
	opPut                     // PutTCP the last lent conn.
	opDial                    // OpenActive and send SYN: SYN-SENT.
	opListen                  // OpenListen: LISTEN, as a Listener does on SYN.
	opCloseRead               // Release conn data to the pool.
	opAbort                   // Abort conn.
	opExpire                  // Advance clock past pool timeouts and CheckTimeouts.
)

type poolStep struct {
	op      poolOp
	wantErr error
}

func TestTCPPoolLending(t *testing.T) {
	tests := []struct {
		name         string
		steps        []poolStep
		wantState    tcp.State
		wantAcquired int
	}{
		{
			name:         "put fresh frees slot",
			steps:        []poolStep{{op: opGet}, {op: opPut}, {op: opGet}},
			wantState:    tcp.StateClosed,
			wantAcquired: 1,
		},
		{
			name:         "owned conn never reclaimed",
			steps:        []poolStep{{op: opGet}, {op: opGet, wantErr: lneto.ErrExhausted}},
			wantState:    tcp.StateClosed,
			wantAcquired: 1,
		},
		{
			name: "returned conn lent once recyclable",
			steps: []poolStep{{op: opGet}, {op: opDial}, {op: opPut}, {op: opGet, wantErr: lneto.ErrExhausted},
				{op: opAbort}, {op: opGet}},
			wantState:    tcp.StateClosed,
			wantAcquired: 1,
		},
		{
			name:         "released conn still sending not reclaimed",
			steps:        []poolStep{{op: opGet}, {op: opDial}, {op: opCloseRead}, {op: opPut}, {op: opGet, wantErr: lneto.ErrExhausted}},
			wantState:    tcp.StateSynSent,
			wantAcquired: 1,
		},
		{
			name:         "timeout aborts incoming handshake",
			steps:        []poolStep{{op: opGet}, {op: opListen}, {op: opExpire}},
			wantState:    tcp.StateClosed,
			wantAcquired: 1, // Aborted but still owned by its Listener.
		},
		{
			name:         "timeout spares dial handshake",
			steps:        []poolStep{{op: opGet}, {op: opDial}, {op: opExpire}},
			wantState:    tcp.StateSynSent,
			wantAcquired: 1,
		},
		{
			name:         "timed out returned conn freed",
			steps:        []poolStep{{op: opGet}, {op: opListen}, {op: opPut}, {op: opExpire}},
			wantState:    tcp.StateClosed,
			wantAcquired: 0,
		},
	}
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 80)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var now atomic.Int64
			now.Store(int64(time.Hour))
			stack := newTestStackClock(t, "s1", 1, ethernet.MaxMTU, 1, 0, now.Load)
			pool := newTestTCPPool(t, stack, TCPPoolConfig{PoolSize: 1})
			laddr := netip.AddrPortFrom(netip.AddrFrom4(stack.Addr4()), 1234)
			var conn *tcp.Conn
			for i, step := range tt.steps {
				var err error
				switch step.op {
				case opGet:
					var got *tcp.Conn
					got, _, err = pool.GetTCP(laddr, raddr, true)
					if err != step.wantErr {
						t.Fatalf("step %d GetTCP: got err %v, want %v", i, err, step.wantErr)
					} else if err == nil {
						conn = got
					}
					continue
				case opPut:
					pool.PutTCP(conn)
				case opDial:
					if err = conn.OpenActive(laddr.Port(), raddr, 100); err == nil {
						var buf [128]byte
						buf[0] = 0x45 // IPv4 header Encapsulate writes addresses into.
						_, err = conn.Encapsulate(buf[:], 0, 20)
					}
				case opListen:
					err = conn.OpenListen(laddr.Port(), 100)
				case opCloseRead:
					err = conn.CloseRead()
				case opAbort:
					conn.Abort()
				case opExpire:
					now.Add(int64(time.Hour))
					pool.CheckTimeouts()
				}
				if err != nil {
					t.Fatalf("step %d op %d: %v", i, step.op, err)
				}
			}
			if got := conn.State(); got != tt.wantState {
				t.Errorf("conn state: got %s, want %s", got, tt.wantState)
			}
			if got := pool.NumberOfAcquired(); got != tt.wantAcquired {
				t.Errorf("pool acquired: got %d, want %d", got, tt.wantAcquired)
			}
		})
	}
}

// recordingPool denies every GetTCP with err and records its arguments.
type recordingPool struct {
	err  error
	reqs []poolReq
}

// poolReq records [tcp.Pool.GetTCP] arguments.
type poolReq struct {
	local, remote netip.AddrPort
	active        bool
}

func (p *recordingPool) GetTCP(local, remote netip.AddrPort, active bool) (*tcp.Conn, any, error) {
	p.reqs = append(p.reqs, poolReq{local: local, remote: remote, active: active})
	return nil, nil, p.err
}
func (p *recordingPool) PutTCP(*tcp.Conn) { panic("PutTCP of conn never lent") }
func (p *recordingPool) CheckTimeouts()   {}

// StackGo waits on lneto.ErrExhausted up to the dial timeout and fails right away on any other pool error.
func TestStackGoDialPoolErrors(t *testing.T) {
	errDenied := errors.New("denied by policy")
	tests := []struct {
		name        string
		poolErr     error
		dialTimeout time.Duration
		wantErr     error
	}{
		{name: "final error", poolErr: errDenied, dialTimeout: time.Hour, wantErr: errDenied},
		{name: "exhausted", poolErr: lneto.ErrExhausted, dialTimeout: 20 * time.Millisecond, wantErr: lneto.ErrExhausted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cl := newTestStack(t, "cl1", 1, ethernet.MaxMTU, 1, 0)
			pool := &recordingPool{err: tt.poolErr}
			sg := cl.StackBlocking(backoffYield).StackGo(StackGoConfig{
				TCPPool:        pool,
				DialTimeout:    tt.dialTimeout,
				TCPDialRetries: 1,
			})
			raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 443)
			laddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 0)
			done := make(chan error, 1)
			go func() {
				_, err := sg.SocketNetip(context.Background(), "tcp", syscall.AF_INET, sockSTREAM, laddr, raddr)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("dial: got err %v, want %v", err, tt.wantErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("dial did not return")
			}
			if len(pool.reqs) == 0 {
				t.Fatal("pool not asked for a conn")
			}
			req := pool.reqs[0]
			if !req.active || req.remote != raddr || req.local.Addr() != laddr.Addr() || req.local.Port() == 0 {
				t.Errorf("pool GetTCP call: got %+v, want active from %v (ephemeral port) to %v", req, laddr.Addr(), raddr)
			}
		})
	}
}

// Listeners and dials of one StackGo draw from the same pool.
func TestStackGoListenerAndDialSharePool(t *testing.T) {
	const svPort = 80
	const lim = 16
	sv := newTestStack(t, "sv1", 1, ethernet.MaxMTU, 2, 0)
	cl := newTestStack(t, "cl2", 2, ethernet.MaxMTU, 1, 0)
	sv.SetGatewayHardwareAddr(cl.HardwareAddr())
	cl.SetGatewayHardwareAddr(sv.HardwareAddr())
	tst := testerFrom(t, ethernet.MaxMTU)
	sg := sv.StackBlocking(backoffYield).StackGo(StackGoConfig{
		TCPPool:        newTestTCPPool(t, sv, TCPPoolConfig{PoolSize: 1}),
		DialTimeout:    20 * time.Millisecond,
		TCPDialRetries: 1,
	})
	svaddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort)
	sock, err := sg.SocketNetip(context.Background(), "tcp", syscall.AF_INET, sockSTREAM, svaddr, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	l := sock.(net.Listener)
	defer l.Close()
	clconn := newTestTCPConn(t, ethernet.MaxMTU, 4)
	if err = cl.DialTCP(clconn, 1337, svaddr); err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	claddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), svPort)
	if _, err = dialPumped(t, sg, sv, cl, claddr); !errors.Is(err, lneto.ErrExhausted) {
		t.Fatalf("dial while accepted conn holds the only pool conn: got err %v, want %v", err, lneto.ErrExhausted)
	}
	accepted.Close()
	clconn.Close()
	tst.ensureQuiesce(cl, sv, lim)
	// Slot freed: the dial now reaches the peer, which has no listener and refuses.
	if _, err = dialPumped(t, sg, sv, cl, claddr); !errors.Is(err, lneto.ErrConnRefused) {
		t.Fatalf("dial after accepted conn ended: got err %v, want %v", err, lneto.ErrConnRefused)
	}
}

// newDialPoolStacks returns a server stack listening on raddr with a pool of 2 and a client stack.
func newDialPoolStacks(t *testing.T) (sv, cl *StackAsync, l *tcp.Listener, raddr netip.AddrPort) {
	t.Helper()
	const svPort = 80
	sv = newTestStack(t, "sv1", 1, ethernet.MaxMTU, 1, 0)
	cl = newTestStack(t, "cl2", 2, ethernet.MaxMTU, 2, 0)
	sv.SetGatewayHardwareAddr(cl.HardwareAddr())
	cl.SetGatewayHardwareAddr(sv.HardwareAddr())
	l = newTestListener(t, sv, svPort, TCPPoolConfig{PoolSize: 2})
	return sv, cl, l, netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort)
}

// dialPumped dials raddr with sg, shuttling packets between cl and sv until the dial returns.
func dialPumped(t *testing.T, sg StackGo, cl, sv *StackAsync, raddr netip.AddrPort) (net.Conn, error) {
	t.Helper()
	laddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 0)
	type result struct {
		c   any
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := sg.SocketNetip(context.Background(), "tcp", syscall.AF_INET, sockSTREAM, laddr, raddr)
		done <- result{c: c, err: err}
	}()
	var buf [ethernet.MaxMTU + ethernet.MaxOverheadSize]byte
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case r := <-done:
			if r.err != nil {
				return nil, r.err
			}
			return r.c.(net.Conn), nil
		default:
		}
		for _, p := range [2][2]*StackAsync{{cl, sv}, {sv, cl}} {
			if n, _ := p[0].EgressEthernet(buf[:]); n > 0 {
				p[1].IngressEthernet(buf[:n])
			}
		}
		runtime.Gosched()
	}
	t.Fatal("dial did not return")
	return nil, nil
}

func lnetoConn(c net.Conn) tcp.ConnHandle {
	return c.(interface{ LnetoConn() tcp.ConnHandle }).LnetoConn()
}
