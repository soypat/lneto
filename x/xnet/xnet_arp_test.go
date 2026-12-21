package xnet

import (
	"bytes"
	"context"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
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
