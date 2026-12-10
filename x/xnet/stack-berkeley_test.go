package xnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
)

// Accept over StackGo returns the peer address and a descriptor carrying its data.
func TestStackBerkeley_AcceptOverStackGo(t *testing.T) {
	const svPort, clPort = 80, 1337
	const lim = 16
	sv := newTestStack(t, "sv1", 1, ethernet.MaxMTU, 1, 0)
	cl := newTestStack(t, "cl2", 2, ethernet.MaxMTU, 1, 0)
	sv.SetGatewayHardwareAddr(cl.HardwareAddr())
	cl.SetGatewayHardwareAddr(sv.HardwareAddr())
	tst := testerFrom(t, ethernet.MaxMTU)
	b := NewBerkeleyStack(newTestStackGo(sv, 1, time.Second, 1).Socket, nil)
	svaddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort)

	lfd, err := b.Socket(AF_INET, SOCK_STREAM, int(lneto.IPProtoTCP))
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Bind(lfd, svaddr); err != nil {
		t.Fatal(err)
	}
	if err = b.Listen(lfd, 1); err != nil {
		t.Fatal(err)
	}
	clconn := newTestTCPConn(t, ethernet.MaxMTU, 4)
	if err = cl.DialTCP(clconn, clPort, svaddr); err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)

	cfd, raddr, err := b.Accept(lfd)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), clPort); raddr != want {
		t.Errorf("Accept peer address: got %v, want %v", raddr, want)
	}
	if _, err = b.Send(cfd, []byte("hi"), 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	tst.ensureQuiesce(cl, sv, lim)
	var buf [8]byte
	n, err := clconn.Read(buf[:])
	if err != nil || string(buf[:n]) != "hi" {
		t.Errorf("peer read: got %q, %v; want %q", buf[:n], err, "hi")
	}
}

var _ tlsdial = StackGo{}.DialTLS // StackGo dials IPPROTO_TLS sockets.

// sinkConn records what is written to it.
type sinkConn struct {
	net.Conn
	wrote []byte
}

func (c *sinkConn) SetWriteDeadline(time.Time) error { return nil }
func (c *sinkConn) Write(b []byte) (int, error)      { c.wrote = append(c.wrote, b...); return len(b), nil }

// Connect dials IPPROTO_TLS sockets only through the TLS dialer, never as plain TCP.
func TestStackBerkeley_ConnectTLS(t *testing.T) {
	errDial := errors.New("test: TLS dial failed")
	bound := netip.MustParseAddrPort("10.0.0.1:1234")
	raddr := netip.MustParseAddrPort("10.0.0.2:443")
	const host = "example.com"
	tests := []struct {
		name     string
		proto    int
		noDialer bool
		bind     bool
		dialErr  error
		wantErr  error
		wantTLS  bool // Connection made by the TLS dialer, else by gosocket.
	}{
		{name: "TLS without dialer", proto: _IPPROTO_TLS, noDialer: true, wantErr: lneto.ErrUnsupported},
		{name: "TLS", proto: _IPPROTO_TLS, wantTLS: true},
		{name: "TLS bound", proto: _IPPROTO_TLS, bind: true, wantTLS: true},
		{name: "TLS dial fails", proto: _IPPROTO_TLS, dialErr: errDial, wantErr: errDial},
		{name: "TCP with TLS dialer", proto: int(lneto.IPProtoTCP)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tcpConn, tlsConn sinkConn
			var nsock, ntls int
			var gotLaddr, gotRaddr netip.AddrPort
			var gotHost string
			gosock := func(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (any, error) {
				nsock++
				return &tcpConn, nil
			}
			var dial tlsdial
			if !tt.noDialer {
				dial = func(ctx context.Context, laddr, raddr netip.AddrPort, host string) (net.Conn, error) {
					ntls++
					gotLaddr, gotRaddr, gotHost = laddr, raddr, host
					if tt.dialErr != nil {
						return nil, tt.dialErr
					}
					return &tlsConn, nil
				}
			}
			b := NewBerkeleyStack(gosock, dial)
			fd, err := b.Socket(AF_INET, SOCK_STREAM, tt.proto)
			if err != nil {
				t.Fatal(err)
			}
			var wantLaddr netip.AddrPort
			if tt.bind {
				wantLaddr = bound
				if err = b.Bind(fd, bound); err != nil {
					t.Fatal(err)
				}
			}
			err = b.Connect(fd, host, raddr)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Connect err=%v, want %v", err, tt.wantErr)
			}
			isTLS := tt.proto == _IPPROTO_TLS
			if wantSock := !isTLS; (nsock == 1) != wantSock || nsock > 1 {
				t.Errorf("gosocket called %d times, want once only for TCP", nsock)
			}
			if wantDial := isTLS && !tt.noDialer; (ntls == 1) != wantDial || ntls > 1 {
				t.Errorf("TLS dialer called %d times, want once only for TLS", ntls)
			} else if wantDial && (gotLaddr != wantLaddr || gotRaddr != raddr || gotHost != host) {
				t.Errorf("TLS dialer got %v->%v host %q, want %v->%v host %q", gotLaddr, gotRaddr, gotHost, wantLaddr, raddr, host)
			}

			_, err = b.Send(fd, []byte("hi"), 0, time.Time{})
			switch {
			case tt.wantErr != nil:
				if err == nil {
					t.Error("Send on a socket that failed to connect succeeded")
				}
			case err != nil:
				t.Fatal(err)
			case tt.wantTLS && string(tlsConn.wrote) != "hi", !tt.wantTLS && string(tcpConn.wrote) != "hi":
				t.Errorf("Send reached TLS %q, TCP %q; want TLS=%v", tlsConn.wrote, tcpConn.wrote, tt.wantTLS)
			}
		})
	}
}

// deadlineConn records the deadlines set on it.
type deadlineConn struct {
	net.Conn
	read, write time.Time
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error  { c.read = t; return nil }
func (c *deadlineConn) SetWriteDeadline(t time.Time) error { c.write = t; return nil }
func (c *deadlineConn) Read(b []byte) (int, error)         { return 0, nil }
func (c *deadlineConn) Write(b []byte) (int, error)        { return len(b), nil }

// TestStackBerkeley_ZeroDeadlineClears checks that a zero deadline passed to
// Send and Recv clears the deadline an earlier call set.
func TestStackBerkeley_ZeroDeadlineClears(t *testing.T) {
	var s StackBerkeley
	c := &deadlineConn{}
	const fd = 3 // Descriptors 0 to 2 are reserved, see socket.isvalid.
	s.conns = append(s.conns, socket[net.Conn]{sockfd: fd, sock: c})

	soon := time.Now().Add(time.Second)
	s.Recv(fd, make([]byte, 1), 0, soon)
	s.Send(fd, []byte{1}, 0, soon)
	if !c.read.Equal(soon) || !c.write.Equal(soon) {
		t.Fatalf("deadlines not set: read %v write %v", c.read, c.write)
	}
	s.Recv(fd, make([]byte, 1), 0, time.Time{})
	s.Send(fd, []byte{1}, 0, time.Time{})
	if !c.read.IsZero() || !c.write.IsZero() {
		t.Fatalf("zero deadline did not clear: read %v write %v", c.read, c.write)
	}
}
