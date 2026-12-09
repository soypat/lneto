package tlsauto

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// TestConnStdlib has a crypto/tls server echo what Conn writes over loopback TCP while Conn reads
// it back concurrently, then closes each way: the client's close_notify and FIN, then the server's.
func TestConnStdlib(t *testing.T) {
	tests := []struct {
		name     string
		size     int  // Bytes echoed.
		chunk    int  // Most bytes a WaitInput read adds; 0 for no limit.
		sendBuf  int  // SendBuf length.
		zeroCopy bool // Read with WaitInput, BufferedData and ReadDiscard.
	}{
		{name: "one byte", size: 1, sendBuf: 4096},
		{name: "1MiB", size: 1 << 20, sendBuf: 1 << 15},
		{name: "chunks zero-copy", size: 100000, chunk: 1000, sendBuf: 4096, zeroCopy: true},
	}
	der, cert := stdlibCert(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Skip("no loopback:", err)
			}
			defer ln.Close()
			deadline := time.Now().Add(10 * time.Second)
			serverErr := make(chan error, 1)
			go func() {
				sc, err := ln.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				sc.SetDeadline(deadline)
				srv := tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
				_, err = io.Copy(srv, srv) // Until the client's close_notify.
				if cerr := srv.Close(); err == nil {
					err = cerr
				}
				serverErr <- err
			}()
			nc, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			tcp := nc.(*net.TCPConn)

			var hc HandlerClient
			cfg := testConfig(nil)
			cfg.Verifier = x509Verifier{leaf: der}
			var c Conn
			if err = hc.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			} else if err = c.Configure(&hc, make([]byte, test.sendBuf), nil); err != nil {
				t.Fatal(err)
			}
			tr := newTestTransport(hc.MinRecvBuffer(), 0, tcp, tcp)
			tr.chunk, tr.closeW = test.chunk, tcp.CloseWrite
			if err = c.Open(tr); err != nil {
				t.Fatal(err)
			} else if err = c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			sent := testPattern(test.size)
			writeErr := make(chan error, 1)
			go func() {
				n, err := c.Write(sent)
				if err == nil && n != len(sent) {
					err = io.ErrShortWrite
				}
				if cerr := c.Close(); err == nil {
					err = cerr
				}
				writeErr <- err
			}()

			var got []byte
			buf := make([]byte, 1500)
			for err == nil {
				if !test.zeroCopy {
					var n int
					n, err = c.Read(buf)
					got = append(got, buf[:n]...)
				} else if err = c.WaitInput(1); err == nil {
					data, _, _ := c.BufferedData()
					got = append(got, data...)
					c.ReadDiscard(len(data))
				}
			}
			if err != io.EOF {
				t.Fatalf("read %d of %d bytes: %v (%v)", len(got), len(sent), err, connReason(&c))
			} else if err = <-writeErr; err != nil {
				t.Fatalf("Write and Close: %v", err)
			} else if err = <-serverErr; err != nil {
				t.Fatalf("server: %v", err)
			} else if !bytes.Equal(got, sent) {
				t.Fatalf("read back %d bytes other than the %d written", len(got), len(sent))
			}
		})
	}
}
