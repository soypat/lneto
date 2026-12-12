//go:build !tinygo && (linux || darwin)

package rawsock

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// TestDial verifies a dialed connection reports both ends' addresses as its
// peer sees them, and carries data both ways, over IPv4 and IPv6.
func TestDial(t *testing.T) {
	for _, tc := range []struct {
		network, addr string
	}{
		{"tcp4", "127.0.0.1:0"},
		{"tcp6", "[::1]:0"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.addr)
			if err != nil {
				t.Skip(err)
			}
			defer ln.Close()
			raddr := ln.Addr().(*net.TCPAddr).AddrPort()
			var conn Conn
			if err := conn.Dial(raddr, time.Second); err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if got, want := conn.RemoteAddr().String(), peer.LocalAddr().String(); got != want {
				t.Errorf("RemoteAddr = %s, want %s", got, want)
			}
			if got, want := conn.LocalAddr().String(), peer.RemoteAddr().String(); got != want {
				t.Errorf("LocalAddr = %s, want %s", got, want)
			}
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var buf [4]byte
			if _, err := io.ReadFull(peer, buf[:]); err != nil || string(buf[:]) != "ping" {
				t.Fatalf("peer read = %q, %v; want ping", buf, err)
			}
			if _, err := peer.Write([]byte("pong")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(&conn, buf[:]); err != nil || string(buf[:]) != "pong" {
				t.Fatalf("Read = %q, %v; want pong", buf, err)
			}
		})
	}
}

// TestDialListener dials this package's own Listener, reusing one Conn for
// several connections in turn.
func TestDialListener(t *testing.T) {
	var l Listener
	if err := l.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), l.Port())
	var conn, accepted Conn
	for i := range 3 {
		if err := conn.Dial(raddr, 0); err != nil {
			t.Fatal(i, err)
		}
		if err := l.AcceptConn(&accepted); err != nil {
			t.Fatal(i, err)
		}
		msg := []byte{'0' + byte(i)}
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(i, err)
		}
		var buf [1]byte
		if _, err := io.ReadFull(&accepted, buf[:]); err != nil || buf[0] != msg[0] {
			t.Fatalf("%d: read %q, %v", i, buf, err)
		}
		if got, want := accepted.RemoteAddr().String(), conn.LocalAddr().String(); got != want {
			t.Errorf("%d: accepted from %s, dialed from %s", i, got, want)
		}
		conn.Close()
		accepted.Close()
	}
}

// TestDialRefused verifies dialing a port nobody listens on fails promptly,
// with the refusal rather than a timeout.
func TestDialRefused(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raddr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	var conn Conn
	err = conn.Dial(raddr, 5*time.Second)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("Dial = %v, want ECONNREFUSED", err)
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || nerr.Timeout() {
		t.Errorf("Dial = %v, want a net.Error that is not a timeout", err)
	}
}

// TestDialTimeout verifies a handshake nobody answers fails after the timeout
// with a net.Error that reports Timeout. A listener whose accept queue is full
// drops further SYNs, which leaves the handshake hanging without needing an
// unroutable network.
func TestDialTimeout(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(sa.(*syscall.SockaddrInet4).Port))

	const timeout = 100 * time.Millisecond
	var conns [8]Conn
	for i := range conns {
		start := time.Now()
		err := conns[i].Dial(raddr, timeout)
		if err == nil {
			defer conns[i].Close()
			continue // Still room in the queue.
		}
		elapsed := time.Since(start)
		var nerr net.Error
		if !errors.As(err, &nerr) || !nerr.Timeout() {
			t.Fatalf("dial %d: %v, want a timeout", i, err)
		}
		if elapsed < timeout || elapsed > 20*timeout {
			t.Errorf("dial %d timed out after %v, want about %v", i, elapsed, timeout)
		}
		return
	}
	t.Skipf("%d dials completed without the accept queue filling", len(conns))
}

// TestDialAllocs verifies dialing into a reused Conn allocates nothing.
func TestDialAllocs(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "386" {
		t.Skip("socket calls go through socketcall(2) on linux/386, which allocates")
	}
	var l Listener
	if err := l.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), l.Port())
	var conn, accepted Conn
	allocs := testing.AllocsPerRun(20, func() {
		if err := conn.Dial(raddr, time.Second); err != nil {
			t.Fatal(err)
		}
		if err := l.AcceptConn(&accepted); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		accepted.Close()
	})
	if allocs != 0 {
		t.Errorf("Dial allocates %v times, want 0", allocs)
	}
}
