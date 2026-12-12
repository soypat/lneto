//go:build !tinygo && (linux || darwin)

package rawsock

import (
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
)

// TestAcceptConn verifies an accepted connection reports the dialer's address
// and carries data both ways.
func TestAcceptConn(t *testing.T) {
	var l Listener
	if err := l.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dialed, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(l.Port()))))
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	var conn Conn
	if err := l.AcceptConn(&conn); err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got, want := conn.RemoteAddr().String(), dialed.LocalAddr().String(); got != want {
		t.Errorf("RemoteAddr = %s, want %s", got, want)
	}
	if _, err := dialed.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if _, err := io.ReadFull(&conn, buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("Read = %q, %v; want ping", buf, err)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(dialed, buf[:]); err != nil || string(buf[:]) != "pong" {
		t.Fatalf("dialer read = %q, %v; want pong", buf, err)
	}
}

// TestReadPeerClose verifies how a read reports the peer going away: a
// graceful shutdown ends the stream with io.EOF, as net.Conn readers such as
// io.ReadAll expect, and an abortive one fails with ECONNRESET.
func TestReadPeerClose(t *testing.T) {
	for _, tc := range []struct {
		name    string
		linger0 bool // Close with SO_LINGER 0, which sends RST rather than FIN.
		wantEOF bool
	}{
		{name: "graceful", wantEOF: true},
		{name: "reset", linger0: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var l Listener
			if err := l.Listen(0); err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			dialed, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(l.Port()))))
			if err != nil {
				t.Fatal(err)
			}
			var conn Conn
			if err := l.AcceptConn(&conn); err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if tc.linger0 {
				if err := dialed.(*net.TCPConn).SetLinger(0); err != nil {
					t.Fatal(err)
				}
			} else if _, err := dialed.Write([]byte("bye")); err != nil {
				t.Fatal(err)
			}
			dialed.Close()

			got, err := io.ReadAll(&conn)
			switch {
			case tc.wantEOF && (err != nil || string(got) != "bye"):
				t.Errorf("ReadAll = %q, %v; want bye and no error", got, err)
			case tc.wantEOF:
				if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("Read after EOF = %v, want io.EOF", err)
				}
			case !errors.Is(err, syscall.ECONNRESET):
				t.Errorf("ReadAll = %q, %v; want ECONNRESET", got, err)
			}
		})
	}
}
