package xnet

import (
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
	b := NewBerkeleyStack(newTestStackGo(sv, 1, time.Second, 1).Socket)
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
