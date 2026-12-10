package xnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/tcp"
)

var errFakeTLS = errors.New("test: TLS handshake failed")

// fakeTLS records its DialTLS call and fails with err, or wraps conn in a fakeTLSConn.
type fakeTLS struct {
	err  error
	conn net.Conn
	host string
}

type fakeTLSConn struct{ net.Conn }

func (f *fakeTLS) DialTLS(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	f.conn, f.host = conn, host
	if f.err != nil {
		return nil, f.err
	}
	return fakeTLSConn{conn}, nil
}

// tlsTransport is what a TLS implementation reads records through in place, as tlsauto.Transport.
type tlsTransport interface {
	net.Conn
	lneto.ReaderBuffered
	IsValid() bool
	WaitInput(n int) error
	LnetoConn() tcp.ConnHandle
}

// newTLSTestStacks returns a client resolving through a [dnsTestServer] and a server peer at 10.0.0.2.
func newTLSTestStacks(t *testing.T, seed int64, mtu uint16) (cl, sv *StackAsync) {
	t.Helper()
	cl = new(StackAsync)
	err := cl.Reset(StackConfig{
		Hostname:          "cl1",
		RandSeed:          seed,
		StaticAddress4:    dnsTestClientAddr.As4(),
		HardwareAddress:   dnsTestClientMAC,
		DNSServer:         dnsTestServerAddr,
		MTU:               mtu,
		ICMPQueueLimit:    2,
		MaxActiveTCPPorts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	sv = newTestStack(t, "sv2", ^seed, mtu, 1, 0)
	cl.SetGatewayHardwareAddr(sv.HardwareAddr())
	sv.SetGatewayHardwareAddr(cl.HardwareAddr())
	return cl, sv
}

// isToDNSTestServer reports frame is addressed to the [dnsTestServer].
func isToDNSTestServer(frame []byte) bool {
	efrm, err := ethernet.NewFrame(frame)
	if err != nil || efrm.EtherTypeOrSize() != ethernet.TypeIPv4 {
		return false
	}
	ifrm, err := ipv4.NewFrame(efrm.Payload())
	return err == nil && *ifrm.DestinationAddr() == dnsTestServerAddr.As4()
}

// DialTLS dials TCP, resolving host when given no address, hands the conn to the TLSDialer and
// closes it when the handshake fails.
func TestStackGoDialTLS(t *testing.T) {
	const seed = 4321
	const svPort = 443
	const mtu = ethernet.MaxMTU
	svaddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), svPort)
	zone := map[string][]dnsRR{"example.com": {rrA("example.com", "10.0.0.2")}}
	tests := []struct {
		name        string
		tls         *fakeTLS   // nil: no TLSDialer configured.
		addr        netip.Addr // Dialed address, zero or unspecified to resolve host.
		host        string
		noDial      bool // DialTLS fails before dialing.
		wantErr     error
		wantQueries int
	}{
		{name: "no TLSDialer", addr: svaddr.Addr(), host: "example.com", noDial: true, wantErr: lneto.ErrUnsupported},
		{name: "handshake ok", tls: &fakeTLS{}, addr: svaddr.Addr(), host: "example.com"},
		{name: "handshake ok by address", tls: &fakeTLS{}, addr: svaddr.Addr(), host: ""},
		{name: "handshake fails", tls: &fakeTLS{err: errFakeTLS}, addr: svaddr.Addr(), host: "example.com", wantErr: errFakeTLS},
		// TinyGo's net.DialTLS passes the host with no address.
		{name: "resolve host", tls: &fakeTLS{}, host: "example.com", wantQueries: 1},
		{name: "resolve host unspecified", tls: &fakeTLS{}, addr: netip.IPv4Unspecified(), host: "example.com", wantQueries: 1},
		{name: "resolve IP literal", tls: &fakeTLS{}, host: "10.0.0.2"},
		{name: "resolve unspecified literal", tls: &fakeTLS{}, host: "0.0.0.0", noDial: true, wantErr: lneto.ErrInvalidAddr},
		{name: "no address nor host", tls: &fakeTLS{}, noDial: true, wantErr: lneto.ErrInvalidAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cl, sv := newTLSTestStacks(t, seed, mtu)
			srv := &dnsTestServer{t: t, client: cl, zone: zone}
			svconn := newTestTCPConn(t, mtu, 4)
			if err := sv.ListenTCP4(svconn, svPort); err != nil {
				t.Fatal(err)
			}
			var td TLSDialer
			if tt.tls != nil {
				td = tt.tls
			}
			sg := cl.StackBlocking(backoffYield).StackGo(StackGoConfig{
				TCPPool:        newTestTCPPool(t, cl, TCPPoolConfig{TxBufSize: mtu, RxBufSize: mtu}),
				TLSDialer:      td,
				TCPDialTimeout: time.Second,
				TCPDialRetries: 1,
			})
			laddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 1234)
			raddr := netip.AddrPortFrom(tt.addr, svPort)
			type result struct {
				conn net.Conn
				err  error
			}
			done := make(chan result, 1)
			go func() {
				c, err := sg.DialTLS(context.Background(), laddr, raddr, tt.host)
				done <- result{c, err}
			}()
			var res result
			var buf [mtu + ethernet.MaxOverheadSize]byte
			timeout := time.After(5 * time.Second)
		exchange:
			for {
				select {
				case res = <-done:
					break exchange
				case <-timeout:
					t.Fatal("DialTLS did not return")
				default:
				}
				if n, err := cl.EgressEthernet(buf[:]); err != nil {
					t.Fatal(err)
				} else if n > 0 && isToDNSTestServer(buf[:n]) {
					srv.answer(buf[:n])
				} else if n > 0 {
					sv.IngressEthernet(buf[:n])
				}
				if n, err := sv.EgressEthernet(buf[:]); err != nil {
					t.Fatal(err)
				} else if n > 0 {
					cl.IngressEthernet(buf[:n])
				}
				runtime.Gosched()
			}

			if !errors.Is(res.err, tt.wantErr) {
				t.Fatalf("DialTLS err=%v, want %v", res.err, tt.wantErr)
			}
			if srv.queries != tt.wantQueries {
				t.Errorf("DNS queries %d, want %d", srv.queries, tt.wantQueries)
			}
			if tt.noDial {
				if st := svconn.State(); st != tcp.StateListen {
					t.Errorf("server state %s, want %s: dialed before failing", st, tcp.StateListen)
				} else if tt.tls != nil && tt.tls.conn != nil {
					t.Errorf("TLSDialer called with %v, want no dial", tt.tls.conn)
				}
				return
			}
			if tt.tls.host != tt.host {
				t.Errorf("TLSDialer got host %q, want %q", tt.tls.host, tt.host)
			}
			tr, ok := tt.tls.conn.(tlsTransport)
			if !ok {
				t.Fatalf("TLSDialer got %T, cannot read records in place", tt.tls.conn)
			} else if got := tr.LnetoConn().RemoteAddrPort(); got != svaddr {
				t.Errorf("TLSDialer conn remote %v, want %v", got, svaddr)
			}
			if tt.wantErr != nil {
				if res.conn != nil {
					t.Errorf("DialTLS returned conn %v with error", res.conn)
				}
				if _, err := tr.Write([]byte("x")); err == nil {
					t.Error("TCP conn still writable after failed handshake, want closed")
				}
			} else if res.conn != (fakeTLSConn{tt.tls.conn}) {
				t.Errorf("DialTLS returned %v, want the TLSDialer's conn", res.conn)
			}
		})
	}
}
