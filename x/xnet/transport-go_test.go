//go:build !tinygo

// Excluded from TinyGo, whose net has no connections of the host's.
package xnet

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"os"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsauto"
	"github.com/soypat/lneto/media/rtsp"
)

// Compile time check of interface implementation.
var (
	_ rtsp.Transport    = (*TransportGo)(nil)
	_ tlsauto.Transport = (*TransportGo)(nil)
)

// goPair returns both ends of a TCP connection of the operating system's.
func goPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if client, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// TestTransportGo has messages of all sizes arrive in pieces, which are to be read whole and in place.
func TestTransportGo(t *testing.T) {
	const size = 64
	client, server := goPair(t)
	rng := rand.New(rand.NewSource(1))
	sent := make([]byte, 100_000)
	rng.Read(sent)
	go func() {
		for b := sent; len(b) > 0; {
			n := min(1+rand.Intn(3*size), len(b))
			server.Write(b[:n])
			b = b[n:]
		}
		server.Close()
	}()
	var tr TransportGo
	if err := tr.Reset(client, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	wrapped := 0
	for got := 0; got < len(sent); {
		n := min(1+rng.Intn(size), len(sent)-got)
		if err := tr.WaitInput(n); err != nil {
			t.Fatal(got, err)
		}
		d0, d1, err := tr.BufferedData()
		if err != nil || len(d0)+len(d1) < n {
			t.Fatalf("waited for %d, got %d and %d: %v", n, len(d0), len(d1), err)
		}
		if len(d1) > 0 {
			wrapped++
			if rng.Intn(2) == 0 {
				if !tr.LinearizeInput() {
					t.Fatal("not linearized")
				}
				if d0, d1, _ = tr.BufferedData(); len(d1) != 0 {
					t.Fatal("linearized in two")
				}
			}
		}
		if all := append(bytes.Clone(d0), d1...); !bytes.Equal(all, sent[got:got+len(all)]) {
			t.Fatal("wrong data at", got)
		}
		if m, err := tr.ReadDiscard(n); m != n || err != nil {
			t.Fatal(m, err)
		}
		got += n
	}
	if wrapped == 0 {
		t.Error("never wrapped around the buffer")
	}
	if err := tr.WaitInput(1); err != io.EOF {
		t.Error("want end, got", err)
	}
}

func TestTransportGo_Errors(t *testing.T) {
	var tr TransportGo
	for name, err := range map[string]error{
		"WaitInput": tr.WaitInput(1), "Close": tr.Close(), "SetDeadline": tr.SetDeadline(time.Time{}),
		"SetReadDeadline": tr.SetReadDeadline(time.Time{}), "SetWriteDeadline": tr.SetWriteDeadline(time.Time{}),
	} {
		if err != net.ErrClosed {
			t.Errorf("%s of zero value: %v", name, err)
		}
	}
	if _, err := tr.Write([]byte("a")); err != net.ErrClosed {
		t.Error("Write of zero value:", err)
	}
	client, server := goPair(t)
	if tr.Reset(nil, make([]byte, 8)) != lneto.ErrInvalidConfig || tr.Reset(client, nil) != lneto.ErrInvalidConfig {
		t.Error("bad arguments accepted")
	}
	if err := tr.Reset(client, make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	initial, current := tr.Generation()
	server.Write([]byte("abc"))
	if err := tr.WaitInput(3); err != nil {
		t.Fatal(err)
	}
	tr.SetReadDeadline(time.Unix(1, 0))
	if err := tr.WaitInput(3); err != nil {
		t.Error("deadline counts for what there is already:", err)
	}
	if err := tr.WaitInput(4); err != os.ErrDeadlineExceeded {
		t.Error("want deadline, got", err)
	}
	if err := tr.WaitInput(9); err != lneto.ErrBufferFull {
		t.Error("want full buffer, got", err)
	}
	tr.SetReadDeadline(time.Time{})
	time.AfterFunc(10*time.Millisecond, func() { tr.Close() })
	if err := tr.WaitInput(4); err != net.ErrClosed { // Blocked until then.
		t.Error("want closed, got", err)
	}
	if _, err := tr.Write([]byte("a")); err != net.ErrClosed {
		t.Error("want closed, got", err)
	}
	if current.Load() != initial {
		t.Error("views are still valid")
	}
	client, server = goPair(t)
	if err := tr.Reset(client, tr.in.Buf); err != nil {
		t.Fatal(err)
	} else if current.Load() == initial {
		t.Error("views of the previous connection are not valid")
	}
	data := []byte("xyz")
	server.Write(data)
	if err := tr.WaitInput(3); err != nil {
		t.Fatal(err)
	} else if d0, _, _ := tr.BufferedData(); string(d0) != "xyz" {
		t.Errorf("got %q", d0)
	}
	if n := testing.AllocsPerRun(100, func() {
		server.Write(data)
		tr.WaitInput(6)
		tr.ReadDiscard(3)
	}); n != 0 {
		t.Error(n, "allocations")
	}
}
