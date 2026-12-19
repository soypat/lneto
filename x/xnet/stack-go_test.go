package xnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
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
	Generation() (initial uint32, current *atomic.Uint32)
	WaitInput(n int) error
	LnetoConn() tcp.ConnHandle
}

// newTLSTestStacks returns a client resolving through a [dnsTestServer], timed by nanotime, and a server peer at 10.0.0.2.
func newTLSTestStacks(t *testing.T, seed int64, mtu uint16, nanotime func() int64) (cl, sv *StackAsync) {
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
		Nanotime:          nanotime,
	})
	if err != nil {
		t.Fatal(err)
	}
	sv = newTestStack(t, "sv2", ^seed, mtu, 1, 0)
	cl.SetGatewayHardwareAddr(sv.HardwareAddr())
	sv.SetGatewayHardwareAddr(cl.HardwareAddr())
	return cl, sv
}

// ipv4DstAddr returns the destination address of an IPv4 ethernet frame, else the zero Addr.
func ipv4DstAddr(frame []byte) netip.Addr {
	efrm, err := ethernet.NewFrame(frame)
	if err != nil || efrm.EtherTypeOrSize() != ethernet.TypeIPv4 {
		return netip.Addr{}
	}
	ifrm, err := ipv4.NewFrame(efrm.Payload())
	if err != nil {
		return netip.Addr{}
	}
	return netip.AddrFrom4(*ifrm.DestinationAddr())
}

// isToDNSTestServer reports frame is addressed to the [dnsTestServer].
func isToDNSTestServer(frame []byte) bool { return ipv4DstAddr(frame) == dnsTestServerAddr }

// DialTLS dials TCP, looking host up into scratch when given no address and dialing each answer in
// turn, hands the conn to the TLSDialer and closes it when the handshake fails.
func TestStackGoDialTLS(t *testing.T) {
	const seed = 4321
	const svPort = 443
	const mtu = ethernet.MaxMTU
	svaddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), svPort)
	deadAddr := netip.AddrFrom4([4]byte{10, 0, 0, 3}) // Drops every frame.
	zone := map[string][]dnsRR{
		"example.com":           {rrA("example.com", "10.0.0.2")},
		"sink.example.com":      {rrA("sink.example.com", "0.0.0.0")},
		"sinkfirst.example.com": {rrA("sinkfirst.example.com", "0.0.0.0"), rrA("sinkfirst.example.com", "10.0.0.2")},
		"deadfirst.example.com": {rrA("deadfirst.example.com", "10.0.0.3"), rrA("deadfirst.example.com", "10.0.0.2")},
	}
	tests := []struct {
		name        string
		tls         *fakeTLS   // nil: no TLSDialer configured.
		addr        netip.Addr // Dialed address, zero or unspecified to look host up.
		host        string
		scratch     int  // Length of the lookup scratch.
		canceled    bool // Context canceled before DialTLS.
		wantErr     error
		wantQueries int
		wantDialed  []netip.Addr // Addresses SYNs were sent to, in order.
	}{
		{name: "no TLSDialer", addr: svaddr.Addr(), host: "example.com", wantErr: lneto.ErrUnsupported},
		{name: "handshake ok", tls: &fakeTLS{}, addr: svaddr.Addr(), host: "example.com", wantDialed: []netip.Addr{svaddr.Addr()}},
		{name: "handshake ok by address", tls: &fakeTLS{}, addr: svaddr.Addr(), host: "", wantDialed: []netip.Addr{svaddr.Addr()}},
		{name: "handshake fails", tls: &fakeTLS{err: errFakeTLS}, addr: svaddr.Addr(), host: "example.com", wantErr: errFakeTLS, wantDialed: []netip.Addr{svaddr.Addr()}},
		// TinyGo's net.DialTLS passes the host with no address.
		{name: "look up host", tls: &fakeTLS{}, host: "example.com", scratch: 1, wantQueries: 1, wantDialed: []netip.Addr{svaddr.Addr()}},
		{name: "look up host unspecified", tls: &fakeTLS{}, addr: netip.IPv4Unspecified(), host: "example.com", scratch: 1, wantQueries: 1, wantDialed: []netip.Addr{svaddr.Addr()}},
		{name: "look up without scratch", tls: &fakeTLS{}, host: "example.com", wantErr: lneto.ErrShortBuffer},
		{name: "look up skips sinkhole", tls: &fakeTLS{}, host: "sinkfirst.example.com", scratch: 2, wantQueries: 1, wantDialed: []netip.Addr{svaddr.Addr()}},
		{name: "scratch bounds answers", tls: &fakeTLS{}, host: "sinkfirst.example.com", scratch: 1, wantQueries: 1, wantErr: lneto.ErrInvalidAddr},
		{name: "look up only sinkhole", tls: &fakeTLS{}, host: "sink.example.com", scratch: 2, wantQueries: 1, wantErr: lneto.ErrInvalidAddr},
		{name: "next address after failed dial", tls: &fakeTLS{}, host: "deadfirst.example.com", scratch: 2, wantQueries: 1, wantDialed: []netip.Addr{deadAddr, svaddr.Addr()}},
		{name: "canceled", tls: &fakeTLS{}, host: "deadfirst.example.com", scratch: 2, canceled: true, wantQueries: 1, wantErr: context.Canceled},
		{name: "no address nor host", tls: &fakeTLS{}, scratch: 1, wantErr: lneto.ErrInvalidAddr},
		// IP literals are never a host: RFC 6066 3 forbids them as SNI, the address goes in raddr.
		{name: "IP literal host", tls: &fakeTLS{}, addr: svaddr.Addr(), host: "10.0.0.2", wantErr: lneto.ErrInvalidAddr},
		{name: "IP literal host without address", tls: &fakeTLS{}, host: "10.0.0.2", scratch: 1, wantErr: lneto.ErrInvalidAddr},
		{name: "IPv6 literal host", tls: &fakeTLS{}, addr: svaddr.Addr(), host: "::1", wantErr: lneto.ErrInvalidAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var now atomic.Int64 // Advanced by the exchange loop: dials to deadAddr time out without waiting on wall time.
			cl, sv := newTLSTestStacks(t, seed, mtu, now.Load)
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
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			done := make(chan result, 1)
			go func() {
				c, err := sg.DialTLS(ctx, laddr, raddr, tt.host, make([]netip.Addr, tt.scratch))
				done <- result{c, err}
			}()
			var res result
			var dialed []netip.Addr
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
					dst := ipv4DstAddr(buf[:n])
					if frm, ok := getTCPFrame(buf[:n]); ok {
						if _, flags := frm.OffsetAndFlags(); flags == tcp.FlagSYN && (len(dialed) == 0 || dialed[len(dialed)-1] != dst) {
							dialed = append(dialed, dst) // Retransmitted SYNs counted once.
						}
					}
					if dst == svaddr.Addr() {
						sv.IngressEthernet(buf[:n])
					}
				}
				if n, err := sv.EgressEthernet(buf[:]); err != nil {
					t.Fatal(err)
				} else if n > 0 {
					cl.IngressEthernet(buf[:n])
				}
				now.Add(int64(time.Millisecond))
				runtime.Gosched()
			}

			if !errors.Is(res.err, tt.wantErr) {
				t.Fatalf("DialTLS err=%v, want %v", res.err, tt.wantErr)
			}
			if srv.queries != tt.wantQueries {
				t.Errorf("DNS queries %d, want %d", srv.queries, tt.wantQueries)
			}
			if !slices.Equal(dialed, tt.wantDialed) {
				t.Errorf("dialed %v, want %v", dialed, tt.wantDialed)
			}
			if len(tt.wantDialed) == 0 {
				if tt.tls != nil && tt.tls.conn != nil {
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
