package xnet

import (
	"testing"
	"time"

	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
)

// newRenewTest binds a client with a fake clock to a server granting 100 s
// leases, so T1 is at 50 s and T2 at 87.5 s.
func newRenewTest(t *testing.T) (client, server *StackAsync, now *int64, addr [4]byte) {
	t.Helper()
	svAddr := [4]byte{192, 168, 1, 1}
	server, _ = newDHCPServerStack(t, dhcpv4.ServerConfig{
		ServerAddr:   svAddr,
		Gateway:      svAddr,
		Subnet:       ipv4.PrefixFrom(svAddr, 24),
		LeaseSeconds: 100,
	})
	now = new(int64)
	client = new(StackAsync)
	err := client.Reset(StackConfig{
		Hostname:        "dhcpcl-2",
		RandSeed:        2,
		HardwareAddress: [6]byte{0xbe, 0xef, 0, 0, 0, 2},
		MTU:             dhcpTestMTU,
		Nanotime:        func() int64 { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.StartDHCPv4Request([4]byte{}); err != nil {
		t.Fatal(err)
	}
	shuttle(t, client, server, 8, func() bool { return client.dhcp.State() == dhcpv4.StateBound })
	results, err := client.ResultDHCP()
	if err != nil {
		t.Fatal(err)
	}
	if err = client.AssimilateDHCPResults(results); err != nil {
		t.Fatal(err)
	}
	client.SetGatewayHardwareAddr(server.HardwareAddr())
	return client, server, now, results.AssignedAddr4
}

// egressDHCP advances the clock to sec and returns the frame the client sends, nil if none.
func egressDHCP(t *testing.T, client *StackAsync, now *int64, sec float64) []byte {
	t.Helper()
	*now = int64(sec * float64(time.Second))
	buf := make([]byte, dhcpTestMTU+ethernet.MaxOverheadSize)
	n, err := client.EgressEthernet(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return nil
	}
	return buf[:n]
}

func checkRequestAddrs(t *testing.T, frame []byte, mac [6]byte, src, dst [4]byte) {
	t.Helper()
	if frame == nil {
		t.Fatal("no frame sent")
	}
	efrm, _ := ethernet.NewFrame(frame)
	ifrm, _ := ipv4.NewFrame(frame[14:])
	if got := *efrm.DestinationHardwareAddr(); got != mac {
		t.Errorf("ethernet destination = %x, want %x", got, mac)
	}
	if got := *ifrm.SourceAddr(); got != src {
		t.Errorf("IP source = %v, want %v", got, src)
	}
	if got := *ifrm.DestinationAddr(); got != dst {
		t.Errorf("IP destination = %v, want %v", got, dst)
	}
}

func TestStackAsyncDHCPRenew(t *testing.T) {
	client, server, now, addr := newRenewTest(t)
	if frame := egressDHCP(t, client, now, 49); frame != nil {
		t.Fatal("sent before T1")
	}
	frame := egressDHCP(t, client, now, 51)
	checkRequestAddrs(t, frame, server.HardwareAddr(), addr, server.Addr4())
	if got := client.dhcp.State(); got != dhcpv4.StateRenewing {
		t.Fatalf("state = %s, want renewing", got)
	}
	if err := server.IngressEthernet(frame); err != nil {
		t.Fatal(err)
	}
	shuttle(t, server, client, 2, nil)
	if got := client.dhcp.State(); got != dhcpv4.StateBound {
		t.Fatalf("state after ACK = %s, want bound", got)
	}
	// The renewed lease counts from the ACK.
	egressDHCP(t, client, now, 52)
	if frame := egressDHCP(t, client, now, 100); frame != nil {
		t.Fatal("sent before the new T1")
	}
	if frame := egressDHCP(t, client, now, 103); frame == nil || client.dhcp.State() != dhcpv4.StateRenewing {
		t.Fatalf("no renew at the new T1, state %s", client.dhcp.State())
	}
}

func TestStackAsyncDHCPRebind(t *testing.T) {
	client, server, now, addr := newRenewTest(t)
	if frame := egressDHCP(t, client, now, 51); frame == nil {
		t.Fatal("no renew at T1") // Lost.
	}
	if frame := egressDHCP(t, client, now, 80); frame != nil {
		t.Fatal("retransmitted before 60 s")
	}
	frame := egressDHCP(t, client, now, 88)
	checkRequestAddrs(t, frame, ethernet.BroadcastAddr(), addr, [4]byte{255, 255, 255, 255})
	if got := client.dhcp.State(); got != dhcpv4.StateRebinding {
		t.Fatalf("state = %s, want rebinding", got)
	}
	if err := server.IngressEthernet(frame); err != nil {
		t.Fatal(err)
	}
	shuttle(t, server, client, 2, nil)
	if got := client.dhcp.State(); got != dhcpv4.StateBound {
		t.Fatalf("state after ACK = %s, want bound", got)
	}
	if client.Addr4() != addr {
		t.Fatalf("address = %v, want %v", client.Addr4(), addr)
	}
}

func TestStackAsyncDHCPExpire(t *testing.T) {
	client, _, now, _ := newRenewTest(t)
	for _, sec := range []float64{51, 88, 99} {
		egressDHCP(t, client, now, sec) // All lost.
	}
	if client.Addr4() == ([4]byte{}) {
		t.Fatal("address dropped before the lease ended")
	}
	egressDHCP(t, client, now, 100)
	if got := client.dhcp.State(); got != dhcpv4.StateInit {
		t.Fatalf("state = %s, want init", got)
	}
	if client.Addr4() != ([4]byte{}) {
		t.Fatalf("address %v kept after the lease ended", client.Addr4())
	}
}
