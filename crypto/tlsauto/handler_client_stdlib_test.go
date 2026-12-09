package tlsauto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/soypat/lneto/crypto/tlsraw"
)

// TestHandlerClientStdlib runs HandlerClient against a crypto/tls server over a pipe: handshake,
// the server's NewSessionTicket, application data both ways and close_notify both ways.
func TestHandlerClientStdlib(t *testing.T) {
	der, cert := stdlibCert(t)
	cconn, sconn := net.Pipe()
	defer cconn.Close()
	deadline := time.Now().Add(10 * time.Second)
	cconn.SetDeadline(deadline)
	sconn.SetDeadline(deadline)
	serverErr := make(chan error, 1)
	go func() {
		defer sconn.Close()
		srv := tls.Server(sconn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		serverErr <- stdlibServe(srv)
	}()
	// The client writes from its own goroutine: an unbuffered pipe would deadlock two writers.
	writes := make(chan []byte, 8)
	defer close(writes)
	go func() {
		for b := range writes {
			if _, err := cconn.Write(b); err != nil {
				return
			}
		}
	}()

	var client HandlerClient
	cfg := testConfig(nil)
	cfg.Verifier = x509Verifier{leaf: der}
	if err := client.Configure(&cfg, testResources()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, tlsraw.MaxRecord)
	n, err := client.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	writes <- bytes.Clone(out[:n])
	p := pipeReader{conn: cconn, buf: make([]byte, client.MinRecvBuffer())}
	for !client.HandshakeDone() {
		if _, err = p.recv(&client); err != nil {
			t.Fatalf("handshake Recv: %v (%v)", err, errReason(&client))
		} else if n, err = client.Send(out); err != nil {
			t.Fatalf("handshake Send: %v", err)
		} else if n > 0 {
			writes <- bytes.Clone(out[:n])
		}
	}
	if n, _, err = client.Seal(out, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	writes <- bytes.Clone(out[:n])
	var app []byte
	for len(app) == 0 { // NewSessionTickets come first or not at all.
		if app, err = p.recv(&client); err != nil {
			t.Fatalf("Recv: %v (%v)", err, errReason(&client))
		}
	}
	if string(app) != "pong" {
		t.Fatalf("client read %q", app)
	} else if err = client.Close(); err != nil {
		t.Fatal(err)
	} else if n, err = client.Send(out); err != nil || n == 0 {
		t.Fatalf("Send close_notify: %d %v", n, err)
	}
	writes <- bytes.Clone(out[:n])
	for err == nil {
		if app, err = p.recv(&client); len(app) > 0 {
			t.Fatalf("client read %q after Close", app)
		}
	}
	if err != io.EOF {
		t.Fatalf("Recv of server close_notify: %v (%v)", err, errReason(&client))
	} else if err = <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

// stdlibCert returns a self-signed Ed25519 leaf for testServerName and the crypto/tls
// certificate serving it.
func stdlibCert(t *testing.T) (der []byte, cert tls.Certificate) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{testServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if der, err = x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, priv); err != nil {
		t.Fatal(err)
	}
	return der, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// stdlibServe completes srv's handshake, answers ping with pong and closes once the client has.
func stdlibServe(srv *tls.Conn) error {
	if err := srv.Handshake(); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := srv.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		return fmt.Errorf("read %q: %v", buf[:n], err)
	} else if _, err = srv.Write([]byte("pong")); err != nil {
		return err
	} else if n, err = srv.Read(buf); err != io.EOF {
		return fmt.Errorf("read %q after the client's close_notify: %v", buf[:n], err)
	}
	return srv.Close() // Sends close_notify.
}

// pipeReader reads records off a transport into buf for HandlerClient.Recv.
type pipeReader struct {
	conn   net.Conn
	buf    []byte
	filled int
}

// recv returns a copy of the application data of the next record client handles, nil for any other.
func (p *pipeReader) recv(client *HandlerClient) ([]byte, error) {
	for {
		n, app, err := client.Recv(p.buf[:p.filled])
		if n > 0 || err != nil {
			data := bytes.Clone(app)
			clear(app)
			p.filled = copy(p.buf, p.buf[n:p.filled])
			return data, err
		}
		m, err := p.conn.Read(p.buf[p.filled:])
		if err != nil {
			return nil, err
		}
		p.filled += m
	}
}

func errReason(client *HandlerClient) string {
	alert, side, err := client.ErrReason()
	return fmt.Sprintf("ErrReason %v %v %v", alert, side, err)
}

// x509Verifier trusts one pinned self-signed Ed25519 leaf for the name it holds.
type x509Verifier struct{ leaf []byte }

func (v x509Verifier) VerifyPeer(chain CertChain, scheme uint16, peerIsServer bool, expectName string, msg, sig []byte) error {
	der, err := chain.CertView(0)
	if err != nil || !peerIsServer || scheme != schemeEd25519 || !bytes.Equal(der, v.leaf) {
		return errBadSig
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	} else if err = cert.VerifyHostname(string(expectName)); err != nil {
		return err
	} else if key, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !ed25519.Verify(key, msg, sig) {
		return errors.Join(errBadSig, errors.New("x509 signature"))
	}
	return nil
}
