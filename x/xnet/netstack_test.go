package xnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
)

func TestNetstackAccessors(t *testing.T) {
	var ns Netstack
	backoff := lneto.BackoffStrategy(func(uint) time.Duration { return time.Millisecond })
	err := ns.Reset(NetstackConfig{
		TCPPoolConfig: TCPPoolConfig{
			PoolSize:   1,
			QueueSize:  1,
			TxBufSize:  512,
			RxBufSize:  512,
			NewBackoff: func() lneto.BackoffStrategy { return backoff },
			// Pool built on Reset: invalid pool config fails Reset.
			EstablishedTimeout: time.Second,
			ClosingTimeout:     time.Second,
		},
		BackoffStack: backoff,
		StackConfig: StackConfig{
			Hostname:        "ns",
			RandSeed:        1,
			StaticAddress4:  [4]byte{192, 168, 1, 1},
			HardwareAddress: [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00},
			MTU:             ethernet.MaxMTU,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sa := ns.StackAsync()
	if sa.HardwareAddr() != [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x00} {
		t.Fatal("StackAsync does not return the configured stack")
	}
	if err := sa.SetAddr4([4]byte{10, 0, 0, 7}); err != nil {
		t.Fatal(err)
	}
	if ns.IPAddr4() != [4]byte{10, 0, 0, 7} {
		t.Fatal("changes through StackAsync are not seen by Netstack")
	}
	if ns.StackGo().blk.async != sa {
		t.Fatal("StackGo is not built on the Netstack StackAsync")
	}
}

// dialOver runs dial while forwarding frames between a and b, failing t if it does not return.
func dialOver[T any](t *testing.T, a, b *StackAsync, dial func() (T, error)) (T, error) {
	t.Helper()
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := dial()
		done <- result{v, err}
	}()
	var buf [ethernet.MaxMTU + ethernet.MaxOverheadSize]byte
	timeout := time.After(5 * time.Second)
	for {
		select {
		case res := <-done:
			return res.v, res.err
		case <-timeout:
			t.Fatal("dial did not return")
		default:
		}
		if n, err := a.EgressEthernet(buf[:]); err != nil {
			t.Fatal(err)
		} else if n > 0 {
			b.IngressEthernet(buf[:n])
		}
		if n, err := b.EgressEthernet(buf[:]); err != nil {
			t.Fatal(err)
		} else if n > 0 {
			a.IngressEthernet(buf[:n])
		}
		runtime.Gosched()
	}
}

// Plain TCP sockets and DialTLS draw conns from separate pools, so TLS record buffers do not size every TCP conn.
func TestNetstackDialTLS(t *testing.T) {
	const seed = 1234
	const svPort = 443
	const mtu = ethernet.MaxMTU
	const tcpRx, tlsRx = 1024, 4096
	tests := []struct {
		name         string
		tls          *fakeTLS // nil: no TLSDialer configured.
		tlsPoolSize  uint16
		dialTLS      bool // Dial with DialTLS, else with Socket.
		wantResetErr error
		wantErr      error
		wantRx       int // SizeInput of the dialed TCP conn.
	}{
		{name: "TCP socket", wantRx: tcpRx},
		{name: "TCP socket with TLS", tls: &fakeTLS{}, tlsPoolSize: 1, wantRx: tcpRx},
		{name: "TLS", tls: &fakeTLS{}, tlsPoolSize: 1, dialTLS: true, wantRx: tlsRx},
		{name: "TLS without TLSDialer", dialTLS: true, wantErr: lneto.ErrUnsupported},
		{name: "TLSDialer without pool", tls: &fakeTLS{}, wantResetErr: lneto.ErrInvalidConfig},
		{name: "TLS pool without TLSDialer", tlsPoolSize: 1, wantResetErr: lneto.ErrInvalidConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			poolConfig := func(size uint16, rx int) TCPPoolConfig {
				if size == 0 {
					return TCPPoolConfig{}
				}
				return TCPPoolConfig{
					PoolSize: size, QueueSize: 4, TxBufSize: mtu, RxBufSize: rx, NewBackoff: newBackoffYield,
					EstablishedTimeout: time.Second, ClosingTimeout: time.Second,
				}
			}
			var td TLSDialer
			if tt.tls != nil {
				td = tt.tls
			}
			var ns Netstack
			err := ns.Reset(NetstackConfig{
				StackConfig: StackConfig{
					Hostname:          "ns1",
					RandSeed:          seed,
					StaticAddress4:    [4]byte{10, 0, 0, 1},
					HardwareAddress:   [6]byte{0xbe, 0xef, 0, 0, 0, 1},
					MTU:               mtu,
					MaxActiveTCPPorts: 2,
				},
				BackoffStack:   backoffYield,
				TCPPoolConfig:  poolConfig(1, tcpRx),
				TCPDialTimeout: time.Second,
				TLSDialer:      td,
				TLSPoolConfig:  poolConfig(tt.tlsPoolSize, tlsRx),
			})
			if !errors.Is(err, tt.wantResetErr) {
				t.Fatalf("Reset err=%v, want %v", err, tt.wantResetErr)
			} else if err != nil {
				return
			}
			sv := newTestStack(t, "sv2", ^seed, mtu, 1, 0)
			cl := ns.StackAsync()
			cl.SetGatewayHardwareAddr(sv.HardwareAddr())
			sv.SetGatewayHardwareAddr(cl.HardwareAddr())
			if err := sv.ListenTCP4(newTestTCPConn(t, mtu, 4), svPort); err != nil {
				t.Fatal(err)
			}
			laddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 1234)
			raddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort)

			var dialed any
			if tt.dialTLS {
				_, err = dialOver(t, cl, sv, func() (net.Conn, error) {
					return ns.DialTLS(context.Background(), laddr, raddr, "example.com", nil)
				})
				if tt.tls != nil {
					dialed = tt.tls.conn
				}
			} else {
				dialed, err = dialOver(t, cl, sv, func() (any, error) {
					return ns.Socket(context.Background(), "tcp", syscall.AF_INET, sockSTREAM, laddr, raddr)
				})
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("dial err=%v, want %v", err, tt.wantErr)
			} else if err != nil {
				return
			}
			rb, ok := dialed.(lneto.ReaderBuffered)
			if !ok {
				t.Fatalf("dialed %T, want a buffered TCP conn", dialed)
			} else if got := rb.SizeInput(); got != tt.wantRx {
				t.Errorf("dialed conn SizeInput=%d, want %d", got, tt.wantRx)
			}
		})
	}
}
