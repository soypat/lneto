package xnet

import (
	"bytes"
	"context"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

func TestARPLocal(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const seed = 1
	s1, s2, c1, c2 := newTCPStacks(t, seed, mtu)
	routerHw := [6]byte{1, 2, 3, 4, 5, 6}
	// Most common case: we have a router in between computers.
	s1.SetGatewayHardwareAddr(routerHw)
	s2.SetGatewayHardwareAddr(routerHw)
	addr1 := netip.AddrPortFrom(netip.AddrFrom4(s1.Addr4()), 1024) // dialer, client.
	addr2 := netip.AddrPortFrom(netip.AddrFrom4(s2.Addr4()), 80)   // listener, server.
	err := s1.AssimilateDHCPResults(&DHCPResults{
		Router:        netip.AddrFrom4([4]byte{10, 0, 0, 255}),
		BroadcastAddr: netip.AddrFrom4(ipv4.BroadcastAddr()),
		AssignedAddr4: s1.Addr4(),
		Subnet:        netip.PrefixFrom(netip.AddrFrom4(s2.Addr4()), 24), // Subnet containing s2 will force an ARP on s1.
		TRenewal:      1000,
		TRebind:       1000,
		TLease:        1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	hw2 := s2.HardwareAddr()
	err = s1.DialTCP(c1, addr1.Port(), addr2) // addr2 MAC address is unknown and must be resolved by stack.
	if err != nil {
		t.Fatal(err)
	}
	err = s2.ListenTCP4(c2, addr2.Port())
	if err != nil {
		t.Fatal(err)
	}
	tst := testerFrom(t, mtu)
	_ = tst
	tst.ARPExchangeOnly(s1, s2)
	hwaddr, err := s1.arp.CacheLookup(addr2.Addr().AsSlice())
	if err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(hwaddr[:], hw2[:]) {
		t.Errorf("expected hardware address %x, got %x", hw2, hwaddr)
	}
}

// TestDoResolveHardwareAddress6Concurrent checks the blocking ARP resolution does not touch
// stack state without its lock while another goroutine drives the stack. Fails under -race.
func TestDoResolveHardwareAddress6Concurrent(t *testing.T) {
	const mtu = 1500
	s1, s2 := newICMPStacks(t, 42, mtu)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, mtu+ethernet.MaxOverheadSize)
		for ctx.Err() == nil {
			exchangeEthernetOnce(t, s1, s2, buf)
			exchangeEthernetOnce(t, s2, s1, buf)
			runtime.Gosched()
		}
	}()
	blk := s1.StackBlocking(backoffYield)
	addr2 := netip.AddrFrom4(s2.Addr4())
	for range 8 {
		hw, err := blk.DoResolveHardwareAddress6(addr2, time.Second)
		if err != nil {
			t.Error(err)
			break
		} else if hw != s2.HardwareAddr() {
			t.Errorf("resolved %x, want %x", hw, s2.HardwareAddr())
		}
	}
	cancel()
	wg.Wait()
}

// DoResolveHardwareAddress6 drops its ARP query while the stack keeps
// egressing; run with -race.
func TestResolveHardwareAddressConcurrentEgress(t *testing.T) {
	s := newTestStack(t, "arp1", 1, ethernet.MaxMTU, 0, 0)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, ethernet.MaxMTU+ethernet.MaxOverheadSize)
		for {
			select {
			case <-done:
				return
			default:
				s.EgressEthernet(buf)
			}
		}
	}()
	blocking := s.StackBlocking(backoffYield)
	for i := range 20 {
		addr := netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)})
		_, err := blocking.DoResolveHardwareAddress6(addr, time.Millisecond)
		if err == nil {
			t.Fatalf("resolved %v with no peer", addr)
		}
	}
	close(done)
	wg.Wait()
}

// TestStackAsyncRetryAfterLostARP checks trying again reaches a host on the subnet whose address was not resolved by the first try.
func TestStackAsyncRetryAfterLostARP(t *testing.T) {
	const firstPort = 1000
	host := netip.AddrPortFrom(netip.AddrFrom4(dhcpServerAddr), 9)
	backoff := func(uint) time.Duration { return lneto.BackoffFlagNop }
	dialUDP := func(s *StackAsync, localPort uint16) error {
		conn := new(udp.Conn)
		err := conn.Configure(udp.ConnConfig{
			RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: dhcpTestMTU, RWBackoff: backoff,
		})
		if err == nil {
			err = s.DialUDP(conn, localPort, host)
		}
		if err == nil {
			_, err = conn.Write([]byte("hello"))
		}
		return err
	}
	tests := []struct {
		name     string
		try      func(s *StackAsync, localPort uint16) error
		wantSent int // IPv4 packets sent after both tries.
	}{
		{name: "udp dial", wantSent: 2, try: dialUDP},
		{name: "tcp dial", wantSent: 2, try: func(s *StackAsync, localPort uint16) error {
			conn := new(tcp.Conn)
			err := conn.Configure(tcp.ConnConfig{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), TxPacketQueueSize: 1, RWBackoff: backoff})
			if err == nil {
				err = s.DialTCP(conn, localPort, host)
			}
			return err
		}},
		{name: "resolve then udp dial", wantSent: 1, try: func(s *StackAsync, localPort uint16) error {
			if localPort == firstPort {
				return s.StartResolveHardwareAddress6(host.Addr())
			}
			return dialUDP(s, localPort)
		}},
		{name: "dhcp renewal", wantSent: 1, try: func(s *StackAsync, _ uint16) error {
			_, err := s.DHCPv4Renew() // Supersedes the previous.
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, Subnet: ipv4.PrefixFrom(dhcpServerAddr, 24)})
			l.useClock(0)
			l.obtainLease()
			egress := func() (frame []byte) {
				n, err := l.client.EgressEthernet(l.buf[:])
				if err != nil {
					t.Fatal(err)
				}
				return l.buf[:n]
			}
			err := tc.try(l.client, firstPort)
			if err != nil {
				t.Fatal(err)
			}
			for lost := egress(); len(lost) > 0; lost = egress() {
				if lost[12] != 0x08 || lost[13] != 0x06 {
					t.Fatalf("sent frame of type %x before resolving host", lost[12:14])
				}
			}
			err = tc.try(l.client, firstPort+1)
			if err != nil {
				t.Fatal(err)
			}
			sent := 0
			for range 6 {
				if frame := egress(); len(frame) > 0 {
					if isIPv4 := frame[12] == 0x08 && frame[13] == 0x00; isIPv4 {
						sent++
						if dst := [6]byte(frame); dst != dhcpServerMAC {
							t.Errorf("sent to %x, want %x", dst, dhcpServerMAC)
						}
					}
					l.server.IngressEthernet(frame)
				}
				n, err := l.server.EgressEthernet(l.buf[:])
				if err != nil {
					t.Fatal(err)
				} else if n > 0 {
					l.client.IngressEthernet(l.buf[:n])
				}
			}
			if sent != tc.wantSent {
				t.Errorf("sent %d packets, want %d", sent, tc.wantSent)
			}
		})
	}
}
