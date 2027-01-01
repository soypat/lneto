package xnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

const dhcpTestMTU = 1500

var (
	dhcpServerAddr = [4]byte{192, 168, 1, 1}
	dhcpServerMAC  = [6]byte{0xde, 0xad, 0, 0, 0, 1}
	dhcpClientMAC  = [6]byte{0xbe, 0xef, 0, 0, 0, 2}
	// dhcpClientID is sent by default: hardware type and address, see RFC 2132.
	dhcpClientID = string([]byte{1, 0xbe, 0xef, 0, 0, 0, 2})
)

// newDHCPServerStack returns a stack hosting a dhcpv4.Server registered as a user UDP node.
func newDHCPServerStack(t *testing.T, svcfg dhcpv4.ServerConfig) (*StackAsync, *dhcpv4.Server) {
	t.Helper()
	var stack StackAsync
	err := stack.Reset(StackConfig{
		Hostname:          "dhcpsv-1",
		RandSeed:          1,
		StaticAddress4:    svcfg.ServerAddr,
		HardwareAddress:   dhcpServerMAC,
		MTU:               dhcpTestMTU,
		MaxActiveUDPPorts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	sv := new(dhcpv4.Server)
	err = sv.Configure(svcfg)
	if err != nil {
		t.Fatal(err)
	}
	err = stack.RegisterUDPBroadcast4(sv, dhcpv4.DefaultClientPort) // DISCOVER and REQUEST are broadcast.
	if err != nil {
		t.Fatal(err)
	}
	return &stack, sv
}

// newDHCPClientStack returns a stack with no IPv4 address configured.
func newDHCPClientStack(t *testing.T) *StackAsync {
	t.Helper()
	var stack StackAsync
	err := stack.Reset(StackConfig{
		Hostname:        "dhcpcl-2",
		RandSeed:        2,
		HardwareAddress: dhcpClientMAC,
		MTU:             dhcpTestMTU,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &stack
}

// shuttle exchanges ethernet frames between a and b, a sending first each round.
// It stops after rounds, when done returns true or when a round moves no data.
func shuttle(t *testing.T, a, b *StackAsync, rounds int, done func() bool) {
	t.Helper()
	buf := make([]byte, dhcpTestMTU+ethernet.MaxOverheadSize)
	pass := func(src, dst *StackAsync) int {
		n, err := src.EgressEthernet(buf)
		if err != nil {
			t.Fatal("egress:", err)
		} else if n == 0 {
			return 0
		}
		err = dst.IngressEthernet(buf[:n])
		if err != nil && err != lneto.ErrPacketDrop {
			t.Fatal("ingress:", err)
		}
		return n
	}
	for range rounds {
		if done != nil && done() {
			return
		}
		moved := pass(a, b)
		moved += pass(b, a)
		if moved == 0 {
			return
		}
	}
}

// dhcpLink connects a DHCP client stack to a server stack and records the DHCP messages the client sends.
type dhcpLink struct {
	t              *testing.T
	client, server *StackAsync
	sent           []dhcpMsg
	// onReply may modify frames sent by the server before the client receives them.
	onReply func(l *dhcpLink, frame []byte)
	lost    map[dhcpv4.MessageType]int // How many of the next messages of each type are lost.
	cancel  context.CancelFunc         // For use by onReply.
	now     time.Duration              // Clock of client after useClock.
	buf     [dhcpTestMTU + ethernet.MaxOverheadSize]byte
}

func newDHCPLink(t *testing.T, svcfg dhcpv4.ServerConfig) *dhcpLink {
	t.Helper()
	server, _ := newDHCPServerStack(t, svcfg)
	return &dhcpLink{t: t, client: newDHCPClientStack(t), server: server, cancel: func() {}}
}

// useClock resets the client to be timed by l.now, set to now.
func (l *dhcpLink) useClock(now time.Duration) {
	l.t.Helper()
	l.now = now
	err := l.client.Reset(StackConfig{
		Hostname:          "dhcpcl-2",
		RandSeed:          2,
		HardwareAddress:   dhcpClientMAC,
		MTU:               dhcpTestMTU,
		MaxActiveUDPPorts: 2,
		MaxActiveTCPPorts: 2,
		Nanotime:          func() int64 { return int64(l.now) },
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

// obtainLease has the client obtain a lease and apply it.
func (l *dhcpLink) obtainLease() {
	l.t.Helper()
	xid, err := l.client.DHCPv4Start(DHCPv4Config{})
	if err != nil {
		l.t.Fatal(err)
	}
	l.run(func() bool {
		state, _ := l.client.DHCPv4Peek(xid)
		return state == dhcpv4.StateBound
	})
	var lease dhcpv4.Lease
	_, err = l.client.DHCPv4Lease(&lease)
	err = errors.Join(err, l.client.AssimilateDHCPv4(&lease))
	if err != nil {
		l.t.Fatal(err)
	}
}

// isLost returns true if frame is a message which l.lost has get lost.
func (l *dhcpLink) isLost(frame []byte) bool {
	msg, ok := parseDHCPMsg(frame)
	if !ok || l.lost[msg.typ] == 0 {
		return false
	}
	l.lost[msg.typ]--
	return true
}

// pump passes one frame each way. As a backoff strategy it drives blocking calls on the client.
func (l *dhcpLink) pump(uint) time.Duration {
	n, err := l.client.EgressEthernet(l.buf[:])
	if err != nil {
		l.t.Error("client egress:", err)
	} else if n > 0 {
		if msg, ok := parseDHCPMsg(l.buf[:n]); ok {
			l.sent = append(l.sent, msg)
		}
		if !l.isLost(l.buf[:n]) {
			l.server.IngressEthernet(l.buf[:n])
		}
	}
	m, err := l.server.EgressEthernet(l.buf[:])
	if err != nil {
		l.t.Error("server egress:", err)
	} else if m > 0 && !l.isLost(l.buf[:m]) {
		if l.onReply != nil {
			l.onReply(l, l.buf[:m])
		}
		l.client.IngressEthernet(l.buf[:m])
	}
	if n+m == 0 {
		return time.Millisecond
	}
	return lneto.BackoffFlagNop
}

// run pumps until done returns true or no frames move.
func (l *dhcpLink) run(done func() bool) {
	for range 16 {
		if done() || l.pump(0) != lneto.BackoffFlagNop {
			return
		}
	}
}

// sentTypes returns the types of the DHCP messages sent by the client.
func (l *dhcpLink) sentTypes() (types []dhcpv4.MessageType) {
	for _, msg := range l.sent {
		types = append(types, msg.typ)
	}
	return types
}

// dhcpMsg is a DHCP message as seen on the wire.
type dhcpMsg struct {
	ethDst   [6]byte
	ipDst    [4]byte
	typ      dhcpv4.MessageType
	flags    dhcpv4.Flags
	ciaddr   [4]byte
	hostname string
	clientID string
}

// discoverMsg returns a DISCOVER as sent by the client.
func discoverMsg(hostname, clientID string, flags dhcpv4.Flags) dhcpMsg {
	return dhcpMsg{ethDst: ethernet.BroadcastAddr(), ipDst: ipv4.BroadcastAddr(), typ: dhcpv4.MsgDiscover,
		flags: flags, hostname: hostname, clientID: clientID}
}

// dhcpFrames returns the layers of an Ethernet frame carrying a DHCP message. ok is false for other frames.
func dhcpFrames(frame []byte) (ifrm ipv4.Frame, ufrm udp.Frame, dfrm dhcpv4.Frame, ok bool) {
	if len(frame) < 14 || binary.BigEndian.Uint16(frame[12:]) != uint16(ethernet.TypeIPv4) {
		return ifrm, ufrm, dfrm, false
	}
	ifrm, err := ipv4.NewFrame(frame[14:])
	if err != nil || ifrm.Protocol() != lneto.IPProtoUDP {
		return ifrm, ufrm, dfrm, false
	}
	ufrm, err = udp.NewFrame(ifrm.Payload())
	if err != nil {
		return ifrm, ufrm, dfrm, false
	} else if port := ufrm.DestinationPort(); port != dhcpv4.DefaultServerPort && port != dhcpv4.DefaultClientPort {
		return ifrm, ufrm, dfrm, false
	}
	dfrm, err = dhcpv4.NewFrame(ufrm.Payload())
	return ifrm, ufrm, dfrm, err == nil
}

// parseDHCPMsg parses the DHCP message in an Ethernet frame. ok is false for other frames.
func parseDHCPMsg(frame []byte) (msg dhcpMsg, ok bool) {
	ifrm, _, dfrm, ok := dhcpFrames(frame)
	if !ok {
		return msg, false
	}
	msg = dhcpMsg{ethDst: [6]byte(frame), ipDst: *ifrm.DestinationAddr(), flags: dfrm.Flags(), ciaddr: *dfrm.CIAddr()}
	err := dfrm.ForEachOption(func(_ int, opt dhcpv4.OptNum, data []byte) error {
		switch opt {
		case dhcpv4.OptMessageType:
			if len(data) == 1 {
				msg.typ = dhcpv4.MessageType(data[0])
			}
		case dhcpv4.OptHostName:
			msg.hostname = string(data)
		case dhcpv4.OptClientIdentifier:
			msg.clientID = string(data)
		}
		return nil
	})
	return msg, err == nil
}

// editReply returns an onReply that applies edit to each raw option of server replies of type typ
// and sends them to the IPv4 and Ethernet broadcast addresses if broadcast.
func editReply(typ dhcpv4.MessageType, broadcast bool, edit func(opt []byte)) func(*dhcpLink, []byte) {
	return func(_ *dhcpLink, frame []byte) {
		msg, _ := parseDHCPMsg(frame)
		ifrm, ufrm, dfrm, ok := dhcpFrames(frame)
		if !ok || msg.typ != typ {
			return
		}
		buf := dfrm.RawData()
		dfrm.ForEachOption(func(off int, _ dhcpv4.OptNum, data []byte) error {
			edit(buf[off : off+2+len(data)])
			return nil
		})
		ufrm.SetCRC(0) // Not checked.
		if broadcast {
			*(*[6]byte)(frame) = ethernet.BroadcastAddr()
			*ifrm.DestinationAddr() = ipv4.BroadcastAddr()
			ifrm.SetCRC(0)
			ifrm.SetCRC(ifrm.CalculateHeaderCRC())
		}
	}
}

// setMsgType is an [editReply] edit that sets the message type to typ.
func setMsgType(typ dhcpv4.MessageType) func(opt []byte) {
	return func(opt []byte) {
		if dhcpv4.OptNum(opt[0]) == dhcpv4.OptMessageType {
			opt[2] = byte(typ)
		}
	}
}

// renameOpt is an [editReply] edit that changes option number from to to.
func renameOpt(from, to dhcpv4.OptNum) func(opt []byte) {
	return func(opt []byte) {
		if dhcpv4.OptNum(opt[0]) == from {
			opt[0] = byte(to)
		}
	}
}

// setSeconds is an [editReply] edit that sets the value of time option num to v.
func setSeconds(num dhcpv4.OptNum, v uint32) func(opt []byte) {
	return func(opt []byte) {
		if dhcpv4.OptNum(opt[0]) == num {
			binary.BigEndian.PutUint32(opt[2:], v)
		}
	}
}

// onReplyType returns an onReply that calls fn on server replies of type typ.
func onReplyType(typ dhcpv4.MessageType, fn func(l *dhcpLink)) func(*dhcpLink, []byte) {
	return func(l *dhcpLink, frame []byte) {
		if msg, _ := parseDHCPMsg(frame); msg.typ == typ {
			fn(l)
		}
	}
}

func TestStackAsyncDHCP(t *testing.T) {
	var (
		svAddr   = dhcpServerAddr
		gwAddr   = [4]byte{192, 168, 1, 254}
		dnsAddr  = [4]byte{8, 8, 8, 8}
		svAddr2  = [4]byte{10, 1, 0, 1}
		discover = discoverMsg("dhcpcl-2", dhcpClientID, 0)
	)
	addr := netip.AddrFrom4
	// lease is granted by svcfg.
	svcfg := dhcpv4.ServerConfig{ServerAddr: svAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: gwAddr, SubnetBits: 24, LeaseSeconds: 3600}}
	lease := leaseWant{
		Router:        addr(gwAddr),
		AssignedAddr4: [4]byte{192, 168, 1, 2},
		ServerAddr:    addr(svAddr),
		Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
		TLease:        3600, TRenewal: 1800, TRebind: 3150,
	}
	tests := []struct {
		name       string
		svcfg      dhcpv4.ServerConfig
		cfg        DHCPv4Config
		preMAC     [6]byte
		clientAddr [4]byte // Client stack address before starting.
		gwMAC      [6]byte // Client stack gateway hardware address before starting.
		// onReply may modify the replies before they reach the client.
		onReply      func(l *dhcpLink, frame []byte)
		wantDiscover dhcpMsg
		want         leaseWant
	}{
		{
			name:         "full-options",
			svcfg:        dhcpv4.ServerConfig{ServerAddr: svAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: gwAddr, DNS: [][4]byte{dnsAddr}, SubnetBits: 24, LeaseSeconds: 7200}},
			wantDiscover: discover,
			want: leaseWant{
				DNSServers:    [][4]byte{dnsAddr},
				Router:        addr(gwAddr),
				AssignedAddr4: [4]byte{192, 168, 1, 2},
				ServerAddr:    addr(svAddr),
				Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
				TLease:        7200, TRenewal: 3600, TRebind: 6300,
			},
		},
		{
			name:         "default-lease",
			svcfg:        dhcpv4.ServerConfig{ServerAddr: svAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: gwAddr, DNS: [][4]byte{dnsAddr}, SubnetBits: 24, LeaseSeconds: 3600}},
			wantDiscover: discover,
			want: leaseWant{
				DNSServers:    [][4]byte{dnsAddr},
				Router:        addr(gwAddr),
				AssignedAddr4: [4]byte{192, 168, 1, 2},
				ServerAddr:    addr(svAddr),
				Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
				TLease:        3600, TRenewal: 1800, TRebind: 3150,
			},
		},
		{
			name:         "no-dns",
			svcfg:        svcfg,
			wantDiscover: discover,
			want:         lease,
		},
		{
			name:         "requested-addr",
			svcfg:        svcfg,
			cfg:          DHCPv4Config{RequestedAddr: [4]byte{192, 168, 1, 50}},
			wantDiscover: discover,
			want: leaseWant{
				Router:        addr(gwAddr),
				AssignedAddr4: [4]byte{192, 168, 1, 50},
				ServerAddr:    addr(svAddr),
				Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
				TLease:        3600, TRenewal: 1800, TRebind: 3150,
			},
		},
		{
			name:         "subnet-16",
			svcfg:        dhcpv4.ServerConfig{ServerAddr: svAddr2, LeaseConfig: dhcpv4.LeaseConfig{Router: svAddr2, SubnetBits: 16, LeaseSeconds: 3600}},
			wantDiscover: discover,
			want: leaseWant{
				Router:        addr(svAddr2),
				AssignedAddr4: [4]byte{10, 1, 0, 2},
				ServerAddr:    addr(svAddr2),
				Subnet:        netip.MustParsePrefix("10.1.0.0/16"),
				TLease:        3600, TRenewal: 1800, TRebind: 3150,
			},
		},
		{
			name:         "mac-changed",
			svcfg:        svcfg,
			preMAC:       [6]byte{0x02, 0, 0, 0, 0xca, 0xfe},
			wantDiscover: discoverMsg("dhcpcl-2", string([]byte{1, 0x02, 0, 0, 0, 0xca, 0xfe}), 0),
			want:         lease,
		},
		{
			name:         "no-router",
			svcfg:        dhcpv4.ServerConfig{ServerAddr: svAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}},
			wantDiscover: discover,
			want: leaseWant{
				AssignedAddr4: [4]byte{192, 168, 1, 2},
				ServerAddr:    addr(svAddr),
				Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
				TLease:        3600, TRenewal: 1800, TRebind: 3150,
			},
		},
		{
			name:         "addressed-client",
			svcfg:        svcfg,
			clientAddr:   [4]byte{10, 9, 9, 9},
			wantDiscover: discoverMsg("dhcpcl-2", dhcpClientID, dhcpv4.FlagBroadcast),
			want:         lease,
		},
		{
			name:         "gateway-mac-set",
			svcfg:        svcfg,
			gwMAC:        [6]byte{0x02, 0, 0, 0, 0, 0xfe},
			wantDiscover: discover,
			want:         lease,
		},
		{
			name:         "hostname",
			svcfg:        svcfg,
			cfg:          DHCPv4Config{Hostname: "other-host"},
			wantDiscover: discoverMsg("other-host", dhcpClientID, 0),
			want:         lease,
		},
		{
			name:         "client-id",
			svcfg:        svcfg,
			cfg:          DHCPv4Config{ClientID: []byte("id-1")},
			wantDiscover: discoverMsg("dhcpcl-2", "id-1", 0),
			want:         lease,
		},
		{
			name:         "ntp",
			svcfg:        dhcpv4.ServerConfig{ServerAddr: svAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: gwAddr, DNS: [][4]byte{dnsAddr}, SubnetBits: 24, LeaseSeconds: 3600}},
			onReply:      editReply(dhcpv4.MsgAck, false, renameOpt(dhcpv4.OptDNSServers, dhcpv4.OptNTPServersAddresses)),
			wantDiscover: discover,
			want: leaseWant{
				NTPServers:    [][4]byte{dnsAddr},
				Router:        addr(gwAddr),
				AssignedAddr4: [4]byte{192, 168, 1, 2},
				ServerAddr:    addr(svAddr),
				Subnet:        netip.MustParsePrefix("192.168.1.0/24"),
				TLease:        3600, TRenewal: 1800, TRebind: 3150,
			},
		},
		{
			name:         "renewal-past-lease",
			svcfg:        svcfg,
			onReply:      editReply(dhcpv4.MsgAck, false, setSeconds(dhcpv4.OptRenewTimeValue, 7200)),
			wantDiscover: discover,
			want:         lease,
		},
		{
			name:         "rebind-omitted",
			svcfg:        svcfg,
			onReply:      editReply(dhcpv4.MsgAck, false, renameOpt(dhcpv4.OptRebindingTimeValue, dhcpv4.OptVendorClassIdentifier)),
			wantDiscover: discover,
			want:         lease,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, tc.svcfg)
			l.onReply = tc.onReply
			client := l.client
			if tc.preMAC != ([6]byte{}) {
				err := client.SetHardwareAddr(tc.preMAC)
				if err != nil {
					t.Fatal(err)
				}
				if got := client.HardwareAddr(); got != tc.preMAC {
					t.Fatalf("HardwareAddr=%x, want %x", got, tc.preMAC)
				}
				if got := client.GatewayHardwareAddr(); got != ethernet.BroadcastAddr() {
					t.Fatalf("GatewayHardwareAddr changed by SetHardwareAddr: %x", got)
				}
			}
			if tc.clientAddr != ([4]byte{}) {
				err := client.SetAddr4(tc.clientAddr)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.gwMAC != ([6]byte{}) {
				client.SetGatewayHardwareAddr(tc.gwMAC)
			}

			var lease dhcpv4.Lease
			_, err := client.DHCPv4Lease(&lease)
			if err == nil {
				t.Fatal("DHCPv4Lease before start: want error")
			}
			xid, err := client.DHCPv4Start(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			l.pump(0) // DISCOVER and OFFER only.
			_, err = client.DHCPv4Lease(&lease)
			if err == nil || lease != (dhcpv4.Lease{}) {
				t.Fatalf("DHCPv4Lease mid-DORA: got %+v err=%v, want error and zero lease", lease, err)
			}
			l.run(func() bool {
				state, _ := client.DHCPv4Peek(xid)
				return state == dhcpv4.StateBound
			})
			if state, ok := client.DHCPv4Peek(xid); state != dhcpv4.StateBound || !ok {
				t.Fatalf("DHCP did not complete, client state %s ok=%v", state, ok)
			}
			if len(l.sent) == 0 || l.sent[0] != tc.wantDiscover {
				t.Errorf("sent %+v\nwant DISCOVER %+v", l.sent, tc.wantDiscover)
			}

			_, err = client.DHCPv4Lease(&lease)
			if err != nil {
				t.Fatal(err)
			}
			checkLease(t, &lease, &tc.want)

			err = client.AssimilateDHCPv4(&lease)
			if err != nil {
				t.Fatal(err)
			}
			if got := client.Addr4(); got != tc.want.AssignedAddr4 {
				t.Errorf("Addr4 after assimilate=%v, want %v", got, tc.want.AssignedAddr4)
			}

			// Internet hosts are reached through the gateway: no ARP query for them on the local network.
			var conn udp.Conn
			err = conn.Configure(udp.ConnConfig{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1,
				RWBackoff: backoffYield, MTU: dhcpTestMTU})
			if err != nil {
				t.Fatal(err)
			}
			err = client.DialUDP4(&conn, 1024, dnsAddr, 53)
			if err != nil {
				t.Fatal(err)
			}
			n, err := client.EgressEthernet(l.buf[:])
			if n != 0 || err != nil {
				t.Errorf("sent frame on dialing %v: %x err=%v", dnsAddr, l.buf[:n], err)
			}
		})
	}
}

func TestStackBlockingDHCP(t *testing.T) {
	const discover, request = dhcpv4.MsgDiscover, dhcpv4.MsgRequest
	svcfg := dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: dhcpServerAddr, SubnetBits: 24, LeaseSeconds: 3600}}
	nakAck := editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgNack))
	dropAck := editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgOffer))
	nakFirstAck := func() func(*dhcpLink, []byte) {
		done := false
		return func(l *dhcpLink, frame []byte) {
			if msg, _ := parseDHCPMsg(frame); msg.typ == dhcpv4.MsgAck && !done {
				nakAck(l, frame)
				done = true
			}
		}
	}
	supersede := func(l *dhcpLink) {
		if _, err := l.client.DHCPv4Start(DHCPv4Config{}); err != nil {
			t.Error(err)
		}
	}
	tests := []struct {
		name      string
		retries   int  // Use StackRetrying if not zero.
		cancelled bool // Context cancelled before call.
		overslept bool // First backoff exchanges all messages and ends past the deadline.
		// onReply may modify the replies before they reach the client.
		onReply func(l *dhcpLink, frame []byte)
		wantErr error
		// wantSent holds the messages the client sends until it has nothing left to send.
		wantSent []dhcpv4.MessageType
	}{
		{name: "ack", wantSent: []dhcpv4.MessageType{discover, request}},
		{name: "nak", wantErr: dhcpv4.ErrNAK, onReply: nakAck, wantSent: []dhcpv4.MessageType{discover, request}},
		{name: "superseded", wantErr: net.ErrClosed, onReply: onReplyType(dhcpv4.MsgAck, supersede),
			wantSent: []dhcpv4.MessageType{discover, request, discover, request}},
		{name: "cancelled", wantErr: context.Canceled, cancelled: true},
		{name: "cancelled-mid-exchange", wantErr: context.Canceled,
			onReply:  onReplyType(dhcpv4.MsgOffer, func(l *dhcpLink) { l.cancel() }),
			wantSent: []dhcpv4.MessageType{discover}},
		{name: "cancelled-on-ack", onReply: onReplyType(dhcpv4.MsgAck, func(l *dhcpLink) { l.cancel() }),
			wantSent: []dhcpv4.MessageType{discover, request}},
		{name: "ack-during-last-backoff", overslept: true, wantSent: []dhcpv4.MessageType{discover, request}},
		{name: "nak-during-last-backoff", overslept: true, wantErr: dhcpv4.ErrNAK, onReply: nakAck,
			wantSent: []dhcpv4.MessageType{discover, request}},
		{name: "no-ack", overslept: true, wantErr: errDeadlineExceed, onReply: dropAck,
			wantSent: []dhcpv4.MessageType{discover, request}},

		{name: "retry-after-nak", retries: 2, onReply: nakFirstAck(),
			wantSent: []dhcpv4.MessageType{discover, request, discover, request}},
		{name: "retry-cancelled", retries: 2, wantErr: context.Canceled, cancelled: true},
		{name: "retry-superseded", retries: 2, wantErr: net.ErrClosed, onReply: onReplyType(dhcpv4.MsgAck, supersede),
			wantSent: []dhcpv4.MessageType{discover, request, discover, request}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, svcfg)
			l.onReply = tc.onReply
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l.cancel = cancel
			if tc.cancelled {
				cancel()
			}
			timeout, backoff := 200*time.Millisecond, l.pump
			if tc.overslept {
				timeout = time.Millisecond
				backoff = func(uint) time.Duration {
					l.run(func() bool { return false })
					time.Sleep(2 * timeout)
					return lneto.BackoffFlagNop
				}
			}
			var lease dhcpv4.Lease
			var err error
			if tc.retries > 0 {
				err = l.client.StackRetrying(backoff).DoDHCPv4(ctx, &lease, DHCPv4Config{}, timeout, tc.retries)
			} else {
				err = l.client.StackBlocking(backoff).DoDHCPv4(ctx, &lease, DHCPv4Config{}, timeout)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
			if addr := lease.Addr().Addr(); err == nil && addr != [4]byte{192, 168, 1, 2} {
				t.Errorf("got address %v", addr)
			}
			l.onReply = nil
			l.run(func() bool { return false }) // Exchanges left behind run to completion.
			if got := l.sentTypes(); !slices.Equal(got, tc.wantSent) {
				t.Errorf("client sent %v, want %v", got, tc.wantSent)
			}
		})
	}
}

// Unanswered messages are sent again after about 1s, 2s, 4s... under the same exchange. See issue #407.
func TestStackBlockingDHCPRetransmit(t *testing.T) {
	const (
		discover, offer, request, ack = dhcpv4.MsgDiscover, dhcpv4.MsgOffer, dhcpv4.MsgRequest, dhcpv4.MsgAck

		timeout = 10 * time.Second
		step    = 10 * time.Millisecond // Of the clock on each backoff.
		always  = 1000
	)
	type types = []dhcpv4.MessageType
	svcfg := dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{Router: dhcpServerAddr, SubnetBits: 24, LeaseSeconds: 3600}}
	tests := []struct {
		name     string
		lost     map[dhcpv4.MessageType]int // How many of the first messages of each type are lost.
		latency  time.Duration              // Of server replies.
		wantErr  error
		wantSent types
	}{
		{name: "none lost", wantSent: types{discover, request}},
		{name: "discover lost", lost: map[dhcpv4.MessageType]int{discover: 1}, wantSent: types{discover, discover, request}},
		{name: "offer lost", lost: map[dhcpv4.MessageType]int{offer: 1}, wantSent: types{discover, discover, request}},
		{name: "request lost", lost: map[dhcpv4.MessageType]int{request: 1}, wantSent: types{discover, request, request}},
		{name: "ack lost", lost: map[dhcpv4.MessageType]int{ack: 1}, wantSent: types{discover, request, request}},
		{name: "each lost once", lost: map[dhcpv4.MessageType]int{discover: 1, offer: 1, request: 1, ack: 1},
			wantSent: types{discover, discover, discover, request, request, request}},
		{name: "no server", lost: map[dhcpv4.MessageType]int{discover: always}, wantErr: errDeadlineExceed,
			wantSent: types{discover, discover, discover, discover}},
		{name: "slow server", latency: 2 * time.Second, wantSent: types{discover, discover, request, request}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			type delivery struct {
				at    time.Duration
				frame []byte
			}
			now := time.Second
			server, _ := newDHCPServerStack(t, svcfg)
			var client StackAsync
			err := client.Reset(StackConfig{
				Hostname:        "dhcpcl-2",
				RandSeed:        2,
				HardwareAddress: dhcpClientMAC,
				MTU:             dhcpTestMTU,
				Nanotime:        func() int64 { return int64(now) },
			})
			if err != nil {
				t.Fatal(err)
			}
			var lost map[dhcpv4.MessageType]int
			var latency time.Duration
			var sent types
			var sentAt []time.Duration
			var replies []delivery
			isLost := func(frame []byte) bool {
				msg, ok := parseDHCPMsg(frame)
				if !ok || lost[msg.typ] == 0 {
					return false
				}
				lost[msg.typ]--
				return true
			}
			blk := client.StackBlocking(func(uint) time.Duration {
				var buf [dhcpTestMTU + ethernet.MaxOverheadSize]byte
				now += step
				n, err := client.EgressEthernet(buf[:])
				if err != nil {
					t.Error("client egress:", err)
				}
				if msg, ok := parseDHCPMsg(buf[:n]); ok {
					sent = append(sent, msg.typ)
					sentAt = append(sentAt, now)
				}
				if n > 0 && !isLost(buf[:n]) {
					server.IngressEthernet(buf[:n])
				}
				n, err = server.EgressEthernet(buf[:])
				if err != nil {
					t.Error("server egress:", err)
				}
				if n > 0 && !isLost(buf[:n]) {
					replies = append(replies, delivery{at: now + latency, frame: slices.Clone(buf[:n])})
				}
				for len(replies) > 0 && replies[0].at <= now {
					client.IngressEthernet(replies[0].frame)
					replies = replies[1:]
				}
				return lneto.BackoffFlagNop
			})
			var lease dhcpv4.Lease
			lost, latency = tc.lost, tc.latency
			err = blk.DoDHCPv4(context.Background(), &lease, DHCPv4Config{}, timeout)
			if addr := lease.Addr().Addr(); err != tc.wantErr {
				t.Errorf("got err %v, want %v", err, tc.wantErr)
			} else if err == nil && addr != [4]byte{192, 168, 1, 2} {
				t.Errorf("got address %v", addr)
			}
			if !slices.Equal(sent, tc.wantSent) {
				t.Errorf("client sent %v, want %v", sent, tc.wantSent)
			}
			wait := time.Second
			for i := 1; i < len(sent); i++ {
				if sent[i] != sent[i-1] {
					wait = time.Second // Previous was answered.
					continue
				}
				got := sentAt[i] - sentAt[i-1]
				if got < wait*3/4 || got > wait*5/4+2*step {
					t.Errorf("message %d sent %v after the previous, want %v within 25%%", i, got, wait)
				}
				wait *= 2
			}
		})
	}
}

// TestStackAsyncDHCPv4LeaseFromLastDiscover checks the lease counts from the last DISCOVER, not from the start of the exchange.
func TestStackAsyncDHCPv4LeaseFromLastDiscover(t *testing.T) {
	const outage, t1 = 2 * time.Hour, 30 * time.Minute
	l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}})
	l.useClock(0)
	if _, err := l.client.DHCPv4Start(DHCPv4Config{}); err != nil {
		t.Fatal(err)
	}
	for { // DISCOVER is lost.
		n, err := l.client.EgressEthernet(l.buf[:])
		if err != nil {
			t.Fatal(err)
		} else if n == 0 {
			break
		}
	}
	l.now = outage
	if step, _, err := l.client.DHCPv4Maintain(); step != dhcpv4.LeaseAwait || err != nil {
		t.Fatalf("after outage: got %s err=%v, want %s", step, err, dhcpv4.LeaseAwait)
	}
	l.run(func() bool { return false })
	for _, age := range []time.Duration{0, time.Minute} {
		l.now = outage + age
		if step, wait, err := l.client.DHCPv4Maintain(); step != dhcpv4.LeaseRenew || wait != t1-age || err != nil {
			t.Errorf("lease of age %s: got %s after %s err=%v, want %s after %s", age, step, wait, err, dhcpv4.LeaseRenew, t1-age)
		}
	}
}

// TestStackAsyncDHCPv4XID checks the xid of an exchange, heard by the whole network, discloses neither the next one nor
// [StackConfig.RandSeed], from which the key that protects TCP and DNS derives without [StackConfig.Entropy].
func TestStackAsyncDHCPv4XID(t *testing.T) {
	entropy := func(dst []byte) (int, error) { return copy(dst, "0123456789abcdef"), nil }
	tests := []struct {
		name    string
		seed    int64
		entropy func(dst []byte) (int, error)
	}{
		{name: "seed", seed: 1234},
		{name: "seed and entropy", seed: 1234, entropy: entropy},
		{name: "seed of high bits", seed: 1 << 32},
		{name: "seed of high bits and entropy", seed: 1 << 32, entropy: entropy},
	}
	dropAck := editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgOffer))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}})
			err := l.client.Reset(StackConfig{
				Hostname: "dhcpcl-2", RandSeed: tc.seed, Entropy: tc.entropy, HardwareAddress: dhcpClientMAC, MTU: dhcpTestMTU,
				Nanotime: func() int64 { return int64(l.now) },
			})
			if err != nil {
				t.Fatal(err)
			}
			if l.client.Prand32() == 0 {
				t.Error("random numbers are all zero")
			}
			var xids []uint32 // Of each exchange, echoed by the server.
			extending := false
			l.onReply = func(l *dhcpLink, frame []byte) {
				if _, _, dfrm, ok := dhcpFrames(frame); ok && (len(xids) == 0 || dfrm.XID() != xids[len(xids)-1]) {
					xids = append(xids, dfrm.XID())
				}
				if extending {
					dropAck(l, frame) // Lease is extended again, by renewing then rebinding.
				}
			}
			for range 2 {
				if _, err = l.client.DHCPv4Start(DHCPv4Config{}); err != nil {
					t.Fatal(err)
				}
				l.run(func() bool { return false })
			}
			extending = true
			var renewals, rebinds int
			for i := 0; i < 1000 && (renewals < 2 || rebinds < 2); i++ { // Waits are short while answers are due.
				l.sent = l.sent[:0]
				_, wait, err := l.client.DHCPv4Maintain()
				if err != nil {
					t.Fatal(err)
				}
				l.run(func() bool { return false })
				for _, msg := range l.sent {
					if msg.ipDst == ipv4.BroadcastAddr() {
						rebinds++
					} else {
						renewals++
					}
				}
				l.now += wait
			}
			if renewals < 2 || rebinds < 2 || len(xids) != 2+renewals+rebinds {
				t.Fatalf("got %d xids of %d renewals and %d rebinds, want xid of each exchange and 2 of each", len(xids), renewals, rebinds)
			}
			known := uint32(tc.seed)
			for i, xid := range xids {
				if xid == internal.Prand32(known) {
					t.Errorf("exchange %d: xid %#x follows from %#x", i, xid, known)
				}
				known = xid
			}
		})
	}
}

func TestStackBlockingDHCPv4Close(t *testing.T) {
	leased := [4]byte{192, 168, 1, 2}
	svcfg := dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}}
	release := dhcpMsg{ethDst: dhcpServerMAC, ipDst: dhcpServerAddr, typ: dhcpv4.MsgRelease, ciaddr: leased, clientID: dhcpClientID}
	noEgress := func(uint) time.Duration { return lneto.BackoffFlagNop }
	tests := []struct {
		name     string
		noLease  bool
		noEgress bool // RELEASE is never sent before the deadline.
		ctxDone  bool // Before the call.
		wantErr  error
		wantSent []dhcpMsg
	}{
		{name: "release", wantSent: []dhcpMsg{release}},
		{name: "no lease", noLease: true},
		{name: "not sent", noEgress: true, wantErr: errDeadlineExceed},
		{name: "ctx done", ctxDone: true, wantErr: context.Canceled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, svcfg)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.ctxDone {
				cancel()
			}
			if !tc.noLease {
				l.obtainLease()
				l.client.SetGatewayHardwareAddr([6]byte{0x02, 0, 0, 0, 0, 0xfe}) // RELEASE is not sent to the router.
				l.sent = nil
			}
			blk := l.client.StackBlocking(l.pump)
			if tc.noEgress {
				blk = l.client.StackBlocking(noEgress)
			}
			err := blk.DoDHCPv4Close(ctx, 10*time.Millisecond)
			if err != tc.wantErr {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
			l.run(func() bool { return false }) // Nothing left to send.
			if !slices.Equal(l.sent, tc.wantSent) {
				t.Errorf("sent %+v\nwant %+v", l.sent, tc.wantSent)
			}
			var lease dhcpv4.Lease
			if _, err = l.client.DHCPv4Lease(&lease); err == nil {
				t.Errorf("lease kept: %+v", lease)
			}
		})
	}
}

func TestStackAsyncDHCPv4Maintain(t *testing.T) {
	const (
		start    = time.Hour // Of client clock, when the lease is requested.
		infinite = 0xffff_ffff
	)
	// request to extend the lease, sent this many seconds after requesting it.
	type request struct {
		at     int
		ethDst [6]byte
	}
	var (
		server       = dhcpServerMAC
		all          = ethernet.BroadcastAddr()
		nakAck       = editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgNack))
		broadcastNAK = editReply(dhcpv4.MsgAck, true, setMsgType(dhcpv4.MsgNack))
		dropAck      = editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgOffer))
	)
	// Leases of 480 seconds have T1=240 and T2=420.
	tests := []struct {
		name  string
		lease uint32
		// setup runs setupAt seconds after requesting the lease.
		setup   func(l *dhcpLink) error
		setupAt int
		latency time.Duration // Of ACKs.
		// onReply may modify replies to requests that extend the lease, at seconds after requesting it.
		onReply      func(l *dhcpLink, frame []byte, at int)
		until        int // Seconds to maintain the lease for.
		wantRequests []request
		wantStep     dhcpv4.LeaseStep // Last returned.
		wantEnd      int              // When it was returned, zero for until.
		wantStarts   []int            // LeaseStart of each extension, in seconds after requesting the lease.
	}{
		{name: "answered", lease: 480, until: 800, wantStep: dhcpv4.LeaseRenew,
			wantRequests: []request{{240, server}, {480, server}, {720, server}}, wantStarts: []int{240, 480, 720}},
		{name: "counts from request", lease: 480, latency: 10 * time.Second, until: 500, wantStep: dhcpv4.LeaseRenew,
			wantRequests: []request{{240, server}, {480, server}}, wantStarts: []int{240, 480}},
		{name: "renewals lost", lease: 480, until: 700, wantStep: dhcpv4.LeaseRenew,
			onReply: func(l *dhcpLink, frame []byte, at int) {
				if at < 420 {
					dropAck(l, frame)
				}
			},
			wantRequests: []request{{240, server}, {330, server}, {390, server}, {420, all}, {660, server}}, wantStarts: []int{420, 660}},
		{name: "expires", lease: 480, until: 700, wantStep: dhcpv4.LeaseRestart, wantEnd: 480,
			onReply:      func(l *dhcpLink, frame []byte, _ int) { dropAck(l, frame) },
			wantRequests: []request{{240, server}, {330, server}, {390, server}, {420, all}}},
		{name: "refused", lease: 480, until: 700, wantStep: dhcpv4.LeaseRestart, wantEnd: 241,
			onReply:      func(l *dhcpLink, frame []byte, _ int) { nakAck(l, frame) },
			wantRequests: []request{{240, server}}},
		{name: "rebind refused", lease: 480, until: 700, wantStep: dhcpv4.LeaseRestart, wantEnd: 421,
			onReply: func(l *dhcpLink, frame []byte, at int) {
				if at < 420 {
					dropAck(l, frame)
				} else {
					broadcastNAK(l, frame)
				}
			},
			wantRequests: []request{{240, server}, {330, server}, {390, server}, {420, all}}},
		{name: "called late", lease: 480, setup: func(*dhcpLink) error { return nil }, setupAt: 450, until: 700, wantStep: dhcpv4.LeaseRenew,
			wantRequests: []request{{450, all}, {690, server}}, wantStarts: []int{450, 690}},
		{name: "infinite", lease: infinite, until: 700, wantStep: dhcpv4.LeaseKeep},
	}
	for _, tc := range tests {
		for _, everySecond := range []bool{false, true} { // Instead of when told to.
			t.Run(fmt.Sprintf("%s/everySecond=%v", tc.name, everySecond), func(t *testing.T) {
				l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: tc.lease}})
				l.useClock(start)
				at := func() int { return int((l.now - start) / time.Second) }
				bound := false
				l.onReply = func(l *dhcpLink, frame []byte) {
					if msg, _ := parseDHCPMsg(frame); msg.typ == dhcpv4.MsgAck {
						l.now += tc.latency
					}
					if bound && tc.onReply != nil {
						tc.onReply(l, frame, at())
					}
				}
				l.obtainLease()
				bound = true
				leased := l.client.Addr4()
				if tc.setup != nil {
					l.now = start + time.Duration(tc.setupAt)*time.Second
					if err := tc.setup(l); err != nil {
						t.Fatal(err)
					}
				}

				var requests []request
				var step dhcpv4.LeaseStep
				var lease dhcpv4.Lease
				var starts []int
				leaseStart, err := l.client.DHCPv4Lease(&lease)
				if err != nil || leaseStart != int64(start) {
					t.Fatalf("got lease start %s err=%v, want %s", time.Duration(leaseStart), err, start)
				}
				end := tc.until
				for at() < tc.until {
					var wait time.Duration
					var err error
					calledAt, nsent := at(), len(l.sent)
					step, wait, err = l.client.DHCPv4Maintain()
					if err != nil {
						t.Fatal(err)
					}
					l.run(func() bool { return false })
					if newStart, err := l.client.DHCPv4Lease(&lease); err == nil && newStart != leaseStart {
						leaseStart = newStart
						starts = append(starts, int((time.Duration(leaseStart)-start)/time.Second))
					}
					for _, msg := range l.sent[nsent:] {
						requests = append(requests, request{calledAt, msg.ethDst})
						if msg.typ != dhcpv4.MsgRequest || msg.ciaddr != leased {
							t.Errorf("sent %+v, want request to extend lease of %v", msg, leased)
						}
					}
					if step == dhcpv4.LeaseRestart {
						end = calledAt
						break
					} else if step == dhcpv4.LeaseKeep {
						break
					} else if wait <= 0 {
						t.Fatalf("got %s after %s at %ds, want positive wait", step, wait, calledAt)
					}
					if everySecond {
						wait = time.Second
					}
					l.now += wait
				}
				if !slices.Equal(requests, tc.wantRequests) {
					t.Errorf("sent requests\n got %v\nwant %v", requests, tc.wantRequests)
				}
				if !slices.Equal(starts, tc.wantStarts) {
					t.Errorf("lease starts got %v, want %v", starts, tc.wantStarts)
				}
				if tc.wantEnd == 0 {
					tc.wantEnd = tc.until
				}
				if step != tc.wantStep || end != tc.wantEnd {
					t.Errorf("got %s at %ds, want %s at %ds", step, end, tc.wantStep, tc.wantEnd)
				}
				_, err = l.client.DHCPv4Lease(&lease)
				if hasLease := tc.wantStep != dhcpv4.LeaseRestart; (err == nil) != hasLease {
					t.Errorf("got lease err %v, want lease=%v", err, hasLease)
				}
				if got := l.client.Addr4(); got != leased {
					t.Errorf("stack address changed from %v to %v", leased, got)
				}
			})
		}
	}
}

// TestStackAsyncDHCPv4MaintainPortTaken checks a request which cannot be sent is reported once and tried again.
func TestStackAsyncDHCPv4MaintainPortTaken(t *testing.T) {
	const t1, retry = 240 * time.Second, 330 * time.Second
	l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 480}})
	l.useClock(0)
	l.obtainLease()
	other := &udpCounter{port: dhcpv4.DefaultClientPort}
	if err := l.client.RegisterUDP4(other, dhcpServerAddr, dhcpv4.DefaultServerPort); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at       time.Duration
		free     bool // Port is freed before.
		wantErr  error
		wantSent int
	}{
		{at: t1 - time.Second},
		{at: t1, wantErr: lneto.ErrAlreadyRegistered},
		{at: t1 + time.Second},
		{at: retry - time.Second, free: true},
		{at: retry, wantSent: 1},
	} {
		if tc.free {
			other.connID.Add(1)
		}
		l.now, l.sent = tc.at, nil
		step, wait, err := l.client.DHCPv4Maintain()
		l.run(func() bool { return false })
		if step != dhcpv4.LeaseRenew || wait <= 0 || err != tc.wantErr || len(l.sent) != tc.wantSent {
			t.Errorf("at %s: got %s after %s, err=%v and %d requests, want err=%v and %d requests",
				tc.at, step, wait, err, len(l.sent), tc.wantErr, tc.wantSent)
		}
	}
}

func TestStackAsyncDHCPv4MaintainNoLease(t *testing.T) {
	l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}})
	expect := func(when string, wantStep dhcpv4.LeaseStep, wantLease bool) {
		t.Helper()
		step, wait, err := l.client.DHCPv4Maintain()
		if step != wantStep || err != nil {
			t.Errorf("%s: got %s err=%v, want %s", when, step, err, wantStep)
		} else if step == dhcpv4.LeaseAwait && wait <= 0 {
			t.Errorf("%s: got wait %s, want positive", when, wait)
		}
		var lease dhcpv4.Lease
		if _, err = l.client.DHCPv4Lease(&lease); (err == nil) != wantLease {
			t.Errorf("%s: got lease err %v, want lease=%v", when, err, wantLease)
		}
	}
	expect("before request", dhcpv4.LeaseRestart, false)
	if _, err := l.client.DHCPv4Start(DHCPv4Config{}); err != nil {
		t.Fatal(err)
	}
	expect("during request", dhcpv4.LeaseAwait, false)
	l.pump(0)
	expect("after offer", dhcpv4.LeaseAwait, false)
	l.obtainLease()
	expect("bound", dhcpv4.LeaseRenew, true)
	l.client.DHCPv4Abort()
	expect("aborted", dhcpv4.LeaseRestart, false)
	l.onReply = editReply(dhcpv4.MsgAck, false, setMsgType(dhcpv4.MsgNack))
	xid, err := l.client.DHCPv4Start(DHCPv4Config{})
	if err != nil {
		t.Fatal(err)
	}
	l.run(func() bool { return false })
	expect("refused", dhcpv4.LeaseRestart, false)
	if state, ok := l.client.DHCPv4Peek(xid); state != dhcpv4.StateClosed || !ok {
		t.Errorf("got refused exchange %s ok=%v, want it to be told from an aborted one", state, ok)
	}
	l.onReply = nil
	l.obtainLease()
	l.useClock(0) // Lease times do not hold for other clocks.
	expect("stack reset", dhcpv4.LeaseRestart, false)
	other := &udpCounter{port: dhcpv4.DefaultClientPort}
	if err := l.client.RegisterUDP4(other, dhcpServerAddr, dhcpv4.DefaultServerPort); err != nil {
		t.Fatal(err)
	}
	if _, err := l.client.DHCPv4Start(DHCPv4Config{}); err != lneto.ErrAlreadyRegistered {
		t.Fatalf("got err %v, want %v", err, lneto.ErrAlreadyRegistered)
	}
	expect("request failed to start", dhcpv4.LeaseRestart, false)
}

// TestStackAsyncDHCPv4MaintainRelease checks DHCPv4Maintain awaits a pending RELEASE instead of extending the lease,
// and drops it unsent once the lease expires.
func TestStackAsyncDHCPv4MaintainRelease(t *testing.T) {
	const (
		lease    = 480 // T1=240, T2=420.
		infinite = 0xffff_ffff
		expiry   = lease * time.Second
	)
	tests := []struct {
		name        string
		lease       uint32
		extendAt    time.Duration // When an unanswered request to extend the lease is sent before closing, zero for none.
		at          time.Duration // Of DHCPv4Maintain after requesting the lease, RELEASE pending.
		wantStep    dhcpv4.LeaseStep
		wantRelease bool // RELEASE is sent, else lease dropped unsent.
	}{
		{name: "renewing then expired", lease: lease, extendAt: 240 * time.Second, at: expiry, wantStep: dhcpv4.LeaseRestart},
		{name: "rebinding before expiry", lease: lease, extendAt: 420 * time.Second, at: expiry - time.Second/2, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
		{name: "before T1", lease: lease, at: 239 * time.Second, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
		{name: "renewal due", lease: lease, at: 240 * time.Second, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
		{name: "rebind due", lease: lease, at: 420 * time.Second, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
		{name: "before expiry", lease: lease, at: expiry - time.Second/2, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
		{name: "expired", lease: lease, at: expiry, wantStep: dhcpv4.LeaseRestart},
		{name: "infinite", lease: infinite, at: expiry, wantStep: dhcpv4.LeaseAwait, wantRelease: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: tc.lease}})
			l.useClock(0)
			l.obtainLease()
			if tc.extendAt > 0 {
				l.now = tc.extendAt
				if step, _, err := l.client.DHCPv4Maintain(); step == dhcpv4.LeaseRestart || err != nil {
					t.Fatalf("extending: got %s err=%v", step, err)
				}
				for n := 1; n > 0; { // Request is lost.
					n, _ = l.client.EgressEthernet(l.buf[:])
				}
			}
			xid, err := l.client.DHCPv4Close()
			if err != nil || xid == 0 {
				t.Fatalf("got xid %#x err=%v, want release pending", xid, err)
			}
			var lease dhcpv4.Lease
			if start, err := l.client.DHCPv4Lease(&lease); err != nil || start != 0 {
				t.Errorf("releasing: got lease start %s err=%v, want lease kept from 0s", time.Duration(start), err)
			}
			l.now, l.sent = tc.at, nil
			step, wait, err := l.client.DHCPv4Maintain()
			if step != tc.wantStep || err != nil {
				t.Fatalf("got %s err=%v, want %s", step, err, tc.wantStep)
			} else if step == dhcpv4.LeaseAwait && (wait <= 0 || tc.lease != infinite && wait > expiry-tc.at) {
				t.Errorf("got wait %s, want positive and within the lease", wait)
			}
			l.run(func() bool { return false })
			var wantSent []dhcpv4.MessageType
			if tc.wantRelease {
				wantSent = []dhcpv4.MessageType{dhcpv4.MsgRelease}
			}
			if got := l.sentTypes(); !slices.Equal(got, wantSent) {
				t.Errorf("sent %v, want %v", got, wantSent)
			}
			if state, ok := l.client.DHCPv4Peek(xid); ok != tc.wantRelease || ok && state != dhcpv4.StateClosed {
				t.Errorf("got release %s ok=%v, want sent=%v", state, ok, tc.wantRelease)
			}
			if step, _, err = l.client.DHCPv4Maintain(); step != dhcpv4.LeaseRestart || err != nil {
				t.Errorf("after release: got %s err=%v, want %s", step, err, dhcpv4.LeaseRestart)
			}
		})
	}
}

// TestStackAsyncDHCPv4MaintainRequest checks a lease is obtained over a lossy network by only calling DHCPv4Maintain after starting.
func TestStackAsyncDHCPv4MaintainRequest(t *testing.T) {
	const (
		discover, offer, request, ack = dhcpv4.MsgDiscover, dhcpv4.MsgOffer, dhcpv4.MsgRequest, dhcpv4.MsgAck

		start    = time.Hour // Of client clock.
		always   = 1000
		firstGap = time.Second
		maxGap   = 64 * time.Second
		poll     = 100 * time.Millisecond
		t1       = 30 * time.Minute // Of lease.
		outage   = 120              // DISCOVERs sent in about two hours.
	)
	type types = []dhcpv4.MessageType
	type lost = map[dhcpv4.MessageType]int
	tests := []struct {
		name     string
		lost     lost
		wantSent types            // Consecutive repeats are removed for LeaseRestart.
		wantStep dhcpv4.LeaseStep // Last returned. LeaseAwait stops once wantSent is sent.
	}{
		{name: "none lost", wantSent: types{discover, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "discover lost", lost: lost{discover: 1}, wantSent: types{discover, discover, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "offer lost", lost: lost{offer: 1}, wantSent: types{discover, discover, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "request lost", lost: lost{request: 1}, wantSent: types{discover, request, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "ack lost", lost: lost{ack: 1}, wantSent: types{discover, request, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "each lost once", lost: lost{discover: 1, offer: 1, request: 1, ack: 1},
			wantSent: types{discover, discover, discover, request, request, request}, wantStep: dhcpv4.LeaseRenew},
		{name: "no server", lost: lost{discover: always}, wantSent: slices.Repeat(types{discover}, 12), wantStep: dhcpv4.LeaseAwait},
		{name: "server gone after offer", lost: lost{request: always}, wantSent: types{discover, request}, wantStep: dhcpv4.LeaseRestart},
		{name: "server back after hours", lost: lost{discover: outage},
			wantSent: append(slices.Repeat(types{discover}, outage+1), request), wantStep: dhcpv4.LeaseRenew},
		{name: "request lost after hours", lost: lost{discover: outage, request: 1},
			wantSent: append(slices.Repeat(types{discover}, outage+1), request, request), wantStep: dhcpv4.LeaseRenew},
	}
	for _, tc := range tests {
		for _, polled := range []bool{false, true} { // Instead of called when told to.
			t.Run(fmt.Sprintf("%s/polled=%v", tc.name, polled), func(t *testing.T) {
				l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: dhcpv4.LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}})
				l.useClock(start)
				l.lost = maps.Clone(tc.lost)
				_, err := l.client.DHCPv4Start(DHCPv4Config{})
				if err != nil {
					t.Fatal(err)
				}
				var step dhcpv4.LeaseStep
				sentAt := l.now // When the last message was sent.
				discoverAt := l.now
				wantGap := firstGap
				l.run(func() bool { return false })
				for l.now < start+4*time.Hour {
					var wait time.Duration
					nsent := len(l.sent)
					step, wait, err = l.client.DHCPv4Maintain()
					if err != nil {
						t.Fatal(err)
					}
					l.run(func() bool { return false })
					if len(l.sent) > nsent {
						if got := l.now - sentAt; got < wantGap*3/4 || got > wantGap*5/4+poll {
							t.Errorf("sent at %s, %s after the previous, want %s within 25%%", l.now, got, wantGap)
						}
						sentAt, wantGap = l.now, min(2*wantGap, maxGap)
						if l.sent[nsent].typ == discover {
							discoverAt = l.now
						}
						if slices.Index(l.sentTypes(), request) >= nsent {
							wantGap = firstGap // Server answered.
						}
					}
					if want := discoverAt + t1 - l.now; step == dhcpv4.LeaseRenew && wait != want {
						t.Errorf("got renewal after %s, want after %s: T1 counts from last DISCOVER", wait, want)
					}
					if step != dhcpv4.LeaseAwait || tc.wantStep == step && len(l.sent) == len(tc.wantSent) {
						break
					} else if wait <= 0 {
						t.Fatalf("got %s after %s at %s, want positive wait", step, wait, l.now)
					}
					if polled {
						wait = poll
					}
					l.now += wait
				}
				sent := l.sentTypes()
				if step == dhcpv4.LeaseRestart {
					sent = slices.Compact(sent)
					if waited := l.now - start; waited < maxGap {
						t.Errorf("gave up after %s", waited)
					}
				}
				if step != tc.wantStep || !slices.Equal(sent, tc.wantSent) {
					t.Errorf("got %s at %s after sending %v, want %s after %v", step, l.now, sent, tc.wantStep, tc.wantSent)
				}
			})
		}
	}
}

// udpCounter counts UDP payloads received and never sends.
type udpCounter struct {
	connID   atomic.Uint32
	port     uint16
	received int
	err      error // Returned on sending and receiving.
}

func (u *udpCounter) ConnectionID() *atomic.Uint32              { return &u.connID }
func (u *udpCounter) Protocol() uint64                          { return uint64(lneto.IPProtoUDP) }
func (u *udpCounter) LocalPort() uint16                         { return u.port }
func (u *udpCounter) Encapsulate([]byte, int, int) (int, error) { return 0, u.err }
func (u *udpCounter) Demux([]byte, int) error {
	u.received++
	return u.err
}

// ip4TestPacket returns a valid IPv4 packet from 192.0.2.200 to dst: a UDP datagram,
// a TCP SYN or an ICMP echo request depending on proto.
func ip4TestPacket(dst [4]byte, proto lneto.IPProto, dstPort uint16) []byte {
	const ipHeader, transport = 20, 24
	pkt := make([]byte, ipHeader+transport)
	ifrm, _ := ipv4.NewFrame(pkt)
	ifrm.SetVersionAndIHL(4, ipHeader/4)
	ifrm.SetTotalLength(uint16(len(pkt)))
	ifrm.SetTTL(64)
	ifrm.SetProtocol(proto)
	*ifrm.SourceAddr() = [4]byte{192, 0, 2, 200}
	*ifrm.DestinationAddr() = dst
	ifrm.SetCRC(ifrm.CalculateHeaderCRC())
	payload := pkt[ipHeader:]
	var crc lneto.CRC791
	switch proto {
	case lneto.IPProtoUDP:
		ufrm, _ := udp.NewFrame(payload)
		ufrm.SetSourcePort(1000)
		ufrm.SetDestinationPort(dstPort)
		ufrm.SetLength(transport) // Zero checksum means none.
	case lneto.IPProtoTCP:
		tfrm, _ := tcp.NewFrame(payload)
		tfrm.SetSourcePort(1000)
		tfrm.SetDestinationPort(dstPort)
		tfrm.SetOffsetAndFlags(5, tcp.FlagSYN)
		ifrm.CRCWriteTCPPseudo(&crc)
		tfrm.SetCRC(crc.PayloadSum16(payload))
	case lneto.IPProtoICMP:
		payload[0] = 8 // Echo request.
		binary.BigEndian.PutUint16(payload[4:], 1)
		binary.BigEndian.PutUint16(payload[2:], crc.PayloadSum16(payload))
	}
	return pkt
}

func TestStackAsyncRegisterUDPBroadcast4(t *testing.T) {
	const (
		bcastPort = 67 // Registered with RegisterUDPBroadcast4.
		plainPort = 68 // Registered with RegisterUDP4.
		udpProto  = lneto.IPProtoUDP
	)
	ours, broadcast := [4]byte{192, 0, 2, 1}, ipv4.BroadcastAddr()
	tests := []struct {
		name      string
		dst       [4]byte
		proto     lneto.IPProto
		port      uint16
		endBcast  bool // End broadcast node registration before receiving.
		want      bool // Packet reaches a node. Dropped otherwise.
		wantReply bool
	}{
		{name: "broadcast", dst: broadcast, proto: udpProto, port: bcastPort, want: true},
		{name: "unicast", dst: ours, proto: udpProto, port: bcastPort, want: true},
		{name: "registration ended", dst: broadcast, proto: udpProto, port: bcastPort, endBcast: true},
		{name: "no permission", dst: broadcast, proto: udpProto, port: plainPort},
		{name: "no permission unicast", dst: ours, proto: udpProto, port: plainPort, want: true},
		{name: "tcp syn", dst: broadcast, proto: lneto.IPProtoTCP, port: bcastPort},
		{name: "tcp syn unicast", dst: ours, proto: lneto.IPProtoTCP, port: bcastPort, wantReply: true},
		{name: "ping", dst: broadcast, proto: lneto.IPProtoICMP},
		{name: "ping unicast", dst: ours, proto: lneto.IPProtoICMP, wantReply: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stack StackAsync
			err := stack.Reset(StackConfig{
				Hostname:          "bcast-1",
				RandSeed:          1,
				StaticAddress4:    ours,
				HardwareAddress:   [6]byte{0xbe, 0xef, 0, 0, 0, 1},
				MTU:               dhcpTestMTU,
				MaxActiveUDPPorts: 2,
				MaxActiveTCPPorts: 1,
				ICMPQueueLimit:    2,
			})
			if err != nil {
				t.Fatal(err)
			}
			bcast, plain := udpCounter{port: bcastPort}, udpCounter{port: plainPort}
			err = errors.Join(
				stack.EnableICMP(true),
				stack.RegisterUDPBroadcast4(&bcast, 0),
				stack.RegisterUDP4(&plain, [4]byte{}, 0),
			)
			if err != nil {
				t.Fatal(err)
			}
			if tc.endBcast {
				bcast.connID.Add(1)
			}
			err = stack.IngressIP(ip4TestPacket(tc.dst, tc.proto, tc.port))
			if err != nil && err != lneto.ErrPacketDrop {
				t.Fatal(err)
			}
			if received := bcast.received + plain.received; received > 1 || (received == 1) != tc.want {
				t.Errorf("packet received %d times, want received=%v", received, tc.want)
			}
			var buf [dhcpTestMTU]byte
			if n, err := stack.EgressIP(buf[:]); err != nil || (n > 0) != tc.wantReply {
				t.Errorf("got reply of length %d err=%v, want reply=%v", n, err, tc.wantReply)
			}
		})
	}
}

// StackConfig.MaxActiveUDPPorts limits registered nodes: failed and ended registrations take no port.
func TestStackAsyncRegisterUDP4Reuse(t *testing.T) {
	ours := [4]byte{192, 0, 2, 1}
	register := func(stack *StackAsync, node *udpCounter) error { return stack.RegisterUDP4(node, [4]byte{}, 0) }
	tests := []struct {
		name string
		// attempt registers a node while a is registered. a is registered after it.
		attempt func(stack *StackAsync, a *udpCounter) error
		wantErr error
	}{
		{name: "port taken", wantErr: lneto.ErrAlreadyRegistered, attempt: func(stack *StackAsync, a *udpCounter) error {
			return register(stack, &udpCounter{port: a.port})
		}},
		{name: "registration ended", attempt: func(stack *StackAsync, a *udpCounter) error {
			a.connID.Add(1)
			return register(stack, a)
		}},
		{name: "closed on sending", attempt: func(stack *StackAsync, a *udpCounter) error {
			var buf [dhcpTestMTU]byte
			a.err = net.ErrClosed
			stack.EgressIP(buf[:])
			a.err = nil
			return register(stack, a)
		}},
		{name: "closed on receiving", attempt: func(stack *StackAsync, a *udpCounter) error {
			a.err = net.ErrClosed
			stack.IngressIP(ip4TestPacket(ours, lneto.IPProtoUDP, a.port))
			a.err = nil
			return register(stack, a)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stack StackAsync
			err := stack.Reset(StackConfig{
				Hostname:          "udp-1",
				RandSeed:          1,
				StaticAddress4:    ours,
				HardwareAddress:   [6]byte{0xbe, 0xef, 0, 0, 0, 1},
				MTU:               dhcpTestMTU,
				MaxActiveUDPPorts: 2,
			})
			if err != nil {
				t.Fatal(err)
			}
			a, b := udpCounter{port: 1001}, udpCounter{port: 1002}
			err = register(&stack, &a)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 5 {
				err = tc.attempt(&stack, &a)
				if err != tc.wantErr {
					t.Fatalf("registration %d: got err %v, want %v", i, err, tc.wantErr)
				}
			}
			err = register(&stack, &b)
			if err != nil {
				t.Fatal("one of two ports taken:", err)
			}
			err = register(&stack, &udpCounter{port: 1003})
			if err != lneto.ErrExhausted {
				t.Errorf("both ports taken: got err %v, want %v", err, lneto.ErrExhausted)
			}
			a.received = 0
			for _, node := range []*udpCounter{&a, &b} {
				err = stack.IngressIP(ip4TestPacket(ours, lneto.IPProtoUDP, node.port))
				if err != nil {
					t.Error(err)
				}
			}
			if a.received != 1 || b.received != 1 {
				t.Errorf("nodes received %d and %d packets, want 1 each", a.received, b.received)
			}
		})
	}
}

// TestStackAsyncAssimilateDHCPv4 checks a lease replaces the address, subnet and DNS server of the stack, a lease without
// DNS server keeps the stack's and the zero Lease clears address and subnet. Rows run in order on one stack.
func TestStackAsyncAssimilateDHCPv4(t *testing.T) {
	var (
		leased     = [4]byte{192, 168, 1, 2}
		neighbor   = [4]byte{192, 168, 1, 77} // On the leased subnet.
		leaseDNS   = [4]byte{8, 8, 8, 8}      // Off subnet: queries go straight to the gateway.
		staticDNS  = netip.AddrFrom4([4]byte{9, 9, 9, 9})
		gatewayMAC = [6]byte{0x02, 0, 0, 0, 0, 0xfe}
	)
	lc := dhcpv4.LeaseConfig{SubnetBits: 24, Router: [4]byte{192, 168, 1, 254}, LeaseSeconds: 3600}
	var leaseNoDNS dhcpv4.Lease // Hard-coded.
	if err := lc.Lease(&leaseNoDNS, leased); err != nil {
		t.Fatal(err)
	}
	lc.DNS = [][4]byte{leaseDNS}
	l := newDHCPLink(t, dhcpv4.ServerConfig{ServerAddr: dhcpServerAddr, LeaseConfig: lc})
	err := l.client.Reset(StackConfig{Hostname: "dhcpcl-2", RandSeed: 2, HardwareAddress: dhcpClientMAC, MTU: dhcpTestMTU,
		MaxActiveUDPPorts: 4, DNSServer: staticDNS})
	if err != nil {
		t.Fatal(err)
	}
	l.client.SetGatewayHardwareAddr(gatewayMAC)
	xid, err := l.client.DHCPv4Start(DHCPv4Config{})
	if err != nil {
		t.Fatal(err)
	}
	l.run(func() bool { state, _ := l.client.DHCPv4Peek(xid); return state == dhcpv4.StateBound })
	var lease dhcpv4.Lease
	if _, err = l.client.DHCPv4Lease(&lease); err != nil {
		t.Fatal(err)
	}
	// firstFrame returns the ethertype and destination of the first frame sent, zero if none.
	firstFrame := func() (etype uint16, dst [6]byte, ifrm ipv4.Frame) {
		n, err := l.client.EgressEthernet(l.buf[:])
		if err != nil || n == 0 {
			return 0, dst, ifrm
		}
		ifrm, _ = ipv4.NewFrame(l.buf[14:n])
		return binary.BigEndian.Uint16(l.buf[12:]), [6]byte(l.buf[:6]), ifrm
	}
	// queriedDNS returns where a lookup is sent, invalid if none can start.
	queriedDNS := func() netip.Addr {
		txid, err := l.client.LookupIPStart(dns.MustNewName("example.com"), dns.TypeA, 1)
		if err != nil {
			return netip.Addr{}
		}
		defer l.client.LookupIPPop(txid)
		if etype, _, ifrm := firstFrame(); etype == uint16(ethernet.TypeIPv4) {
			return netip.AddrFrom4(*ifrm.DestinationAddr())
		}
		t.Fatal("lookup sent no IPv4 frame")
		return netip.Addr{}
	}
	// resolvesNeighbor reports whether a datagram to neighbor is preceded by an ARP query, else sent to the gateway.
	resolvesNeighbor := func() bool {
		var conn udp.Conn
		err := conn.Configure(udp.ConnConfig{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1,
			RWBackoff: backoffYield, MTU: dhcpTestMTU})
		if err == nil {
			err = l.client.DialUDP4(&conn, 2000, neighbor, 9)
		}
		if err == nil {
			_, err = conn.Write([]byte("hi"))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Abort()
		etype, dst, _ := firstFrame()
		if etype != uint16(ethernet.TypeARP) && dst != gatewayMAC {
			t.Fatalf("datagram to %v sent to %x", neighbor, dst)
		}
		return etype == uint16(ethernet.TypeARP)
	}
	tests := []struct {
		name         string
		lease        *dhcpv4.Lease
		wantAddr     [4]byte
		wantDNS      netip.Addr // Invalid for none.
		wantResolves bool       // Hosts of the leased subnet are resolved over ARP, else reached through the gateway.
	}{
		{name: "no DNS keeps static", lease: &leaseNoDNS, wantAddr: leased, wantDNS: staticDNS, wantResolves: true},
		{name: "lease", lease: &lease, wantAddr: leased, wantDNS: netip.AddrFrom4(leaseDNS), wantResolves: true},
		{name: "no DNS keeps leased", lease: &leaseNoDNS, wantAddr: leased, wantDNS: netip.AddrFrom4(leaseDNS), wantResolves: true},
		{name: "zero clears", lease: &dhcpv4.Lease{}, wantDNS: netip.AddrFrom4(leaseDNS)},
		{name: "lease again", lease: &lease, wantAddr: leased, wantDNS: netip.AddrFrom4(leaseDNS), wantResolves: true},
	}
	for _, tc := range tests {
		if err := l.client.AssimilateDHCPv4(tc.lease); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := l.client.Addr4(); got != tc.wantAddr {
			t.Errorf("%s: got address %v, want %v", tc.name, got, tc.wantAddr)
		}
		if tc.wantAddr == ([4]byte{}) {
			if err := l.client.SetAddr4(leased); err != nil { // DNS and subnet are tested from the leased address.
				t.Fatal(err)
			}
		}
		if got := queriedDNS(); got != tc.wantDNS {
			t.Errorf("%s: lookup sent to %v, want %v", tc.name, got, tc.wantDNS)
		}
		if got := resolvesNeighbor(); got != tc.wantResolves {
			t.Errorf("%s: got neighbor resolved=%v, want %v", tc.name, got, tc.wantResolves)
		}
	}
}

// leaseWant is a lease as granted, with renewal and rebinding times made usable by [dhcpv4.LeaseTimes].
// Addresses not granted are invalid. Subnet holds the assigned address.
type leaseWant struct {
	DNSServers    [][4]byte
	NTPServers    [][4]byte
	Router        netip.Addr
	AssignedAddr4 [4]byte
	ServerAddr    netip.Addr
	BroadcastAddr netip.Addr
	Gateway       netip.Addr
	Subnet        netip.Prefix
	TRebind       uint32
	TRenewal      uint32
	TLease        uint32
}

// checkLease checks lease, read through its methods, is want.
func checkLease(t *testing.T, lease *dhcpv4.Lease, want *leaseWant) {
	t.Helper()
	addr := func(a [4]byte, ok bool) netip.Addr {
		if !ok {
			return netip.Addr{}
		}
		return netip.AddrFrom4(a)
	}
	got := &leaseWant{
		DNSServers:    lease.AppendDNSServers(nil),
		NTPServers:    lease.AppendNTPServers(nil),
		Router:        addr(lease.RouterAddr()),
		ServerAddr:    addr(lease.ServerAddr()),
		BroadcastAddr: addr(lease.BroadcastAddr()),
		Gateway:       addr(lease.GatewayAddr()),
		Subnet:        lease.Addr().NetipPrefix(),
		TLease:        lease.IPLeaseSeconds(),
	}
	got.AssignedAddr4 = lease.Addr().Addr()
	got.TRenewal, got.TRebind = dhcpv4.LeaseTimes(lease.RenewalSeconds(), lease.RebindingSeconds(), lease.IPLeaseSeconds())
	if !slices.Equal(got.DNSServers, want.DNSServers) {
		t.Errorf("DNSServers=%v, want %v", got.DNSServers, want.DNSServers)
	}
	if !slices.Equal(got.NTPServers, want.NTPServers) {
		t.Errorf("NTPServers=%v, want %v", got.NTPServers, want.NTPServers)
	}
	if got.Router != want.Router {
		t.Errorf("Router=%v, want %v", got.Router, want.Router)
	}
	if got.AssignedAddr4 != want.AssignedAddr4 {
		t.Errorf("AssignedAddr4=%v, want %v", got.AssignedAddr4, want.AssignedAddr4)
	}
	if got.ServerAddr != want.ServerAddr {
		t.Errorf("ServerAddr=%v, want %v", got.ServerAddr, want.ServerAddr)
	}
	if got.BroadcastAddr != want.BroadcastAddr {
		t.Errorf("BroadcastAddr=%v, want %v", got.BroadcastAddr, want.BroadcastAddr)
	}
	if got.Gateway != want.Gateway {
		t.Errorf("Gateway=%v, want %v", got.Gateway, want.Gateway)
	}
	// Subnet is interface-style: assigned address with the network's prefix length.
	if got.Subnet.Masked() != want.Subnet || want.Subnet.IsValid() && got.Subnet.Addr() != netip.AddrFrom4(want.AssignedAddr4) {
		t.Errorf("Subnet=%v, want network %v holding %v", got.Subnet, want.Subnet, want.AssignedAddr4)
	}
	if got.TLease != want.TLease || got.TRenewal != want.TRenewal || got.TRebind != want.TRebind {
		t.Errorf("lease/renew/rebind=%d/%d/%d, want %d/%d/%d", got.TLease, got.TRenewal, got.TRebind,
			want.TLease, want.TRenewal, want.TRebind)
	}
}

func TestStackAsyncAddrSetters(t *testing.T) {
	var (
		newAddr4 = [4]byte{10, 0, 0, 7}
		newAddr6 = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 7} // 2001:db8::7
		newMAC   = [6]byte{0x02, 0, 0, 0, 0, 0x77}
		gwMAC    = [6]byte{1, 2, 3, 4, 5, 6}
	)
	for _, ipv6 := range []bool{false, true} {
		t.Run("ipv6="+map[bool]string{false: "off", true: "on"}[ipv6], func(t *testing.T) {
			peer := newTestStack(t, "peer-1", 1, dhcpTestMTU, 0, 0)
			cfg := StackConfig{
				Hostname:        "dut-2",
				RandSeed:        2,
				StaticAddress4:  [4]byte{10, 0, 0, 2},
				HardwareAddress: [6]byte{0xbe, 0xef, 0, 0, 0, 2},
				MTU:             dhcpTestMTU,
			}
			if ipv6 {
				cfg.IPv6Stack = DefaultStack6()
			}
			var s StackAsync
			err := s.Reset(cfg)
			if err != nil {
				t.Fatal(err)
			}

			// Gateway hardware address defaults to broadcast.
			if got := s.GatewayHardwareAddr(); got != ethernet.BroadcastAddr() {
				t.Fatalf("default GatewayHardwareAddr=%x, want broadcast", got)
			}
			s.SetGatewayHardwareAddr(gwMAC)
			if got := s.GatewayHardwareAddr(); got != gwMAC {
				t.Fatalf("GatewayHardwareAddr=%x, want %x", got, gwMAC)
			}

			// New IPv4 address must be answered over ARP.
			err = s.SetAddr4(newAddr4)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Addr4(); got != newAddr4 {
				t.Fatalf("Addr4=%v, want %v", got, newAddr4)
			}
			if got := resolveMAC(t, peer, &s, newAddr4); got != cfg.HardwareAddress {
				t.Fatalf("ARP resolved %v to %x, want %x", newAddr4, got, cfg.HardwareAddress)
			}

			// New MAC must be answered over ARP for the same IPv4 address.
			for i := range 2 {
				err = s.SetHardwareAddr(newMAC) // Repeat exercises ARP node re-registration.
				if err != nil {
					t.Fatalf("SetHardwareAddr call %d: %v", i, err)
				}
			}
			if got := s.HardwareAddr(); got != newMAC {
				t.Fatalf("HardwareAddr=%x, want %x", got, newMAC)
			}
			if got := s.GatewayHardwareAddr(); got != gwMAC {
				t.Fatalf("GatewayHardwareAddr changed by SetHardwareAddr: %x", got)
			}
			err = peer.DiscardResolveHardwareAddress6(netip.AddrFrom4(newAddr4))
			if err != nil {
				t.Fatal(err)
			}
			if got := resolveMAC(t, peer, &s, newAddr4); got != newMAC {
				t.Fatalf("ARP resolved %v to %x after SetHardwareAddr, want %x", newAddr4, got, newMAC)
			}

			// IPv6 address.
			err = s.SetAddr6(newAddr6)
			if !ipv6 {
				if err != lneto.ErrUnsupported {
					t.Fatalf("SetAddr6 without IPv6: want ErrUnsupported, got %v", err)
				}
				if got := s.Addr6(); got != ([16]byte{}) {
					t.Fatalf("Addr6 without IPv6=%x, want zero", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Addr6(); got != newAddr6 {
				t.Fatalf("Addr6=%x, want %x", got, newAddr6)
			}
		})
	}
}

// resolveMAC has querier resolve addr over ARP against target.
func resolveMAC(t *testing.T, querier, target *StackAsync, addr [4]byte) [6]byte {
	t.Helper()
	ip := netip.AddrFrom4(addr)
	err := querier.StartResolveHardwareAddress6(ip)
	if err != nil {
		t.Fatal(err)
	}
	var hw [6]byte
	shuttle(t, querier, target, 4, func() bool {
		hw, err = querier.ResultResolveHardwareAddress6(ip)
		return err == nil
	})
	if err != nil {
		t.Fatal("ARP resolution failed:", err)
	}
	return hw
}

// DoLookupIP reads the DNS server while another goroutine applies leases. Run with -race.
func TestDoLookupIPDuringAssimilateDHCPv4(t *testing.T) {
	var s StackAsync
	err := s.Reset(StackConfig{Hostname: "race", RandSeed: 1, HardwareAddress: dhcpClientMAC, MTU: dhcpTestMTU, MaxActiveUDPPorts: 4})
	if err != nil {
		t.Fatal(err)
	}
	backoff := lneto.BackoffStrategy(func(uint) time.Duration { return time.Microsecond })
	rstack := s.StackBlocking(backoff).StackRetrying()
	lc := dhcpv4.LeaseConfig{SubnetBits: 24, DNS: [][4]byte{{10, 0, 0, 1}}, LeaseSeconds: 3600}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 50 {
			var lease dhcpv4.Lease
			if err := lc.Lease(&lease, [4]byte{10, 0, 0, byte(i + 2)}); err != nil {
				t.Error(err)
				return
			}
			if err := s.AssimilateDHCPv4(&lease); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var dst [2]netip.Addr
	for range 20 {
		rstack.DoLookupIP(dst[:], dns.MustNewName("example.com"), time.Millisecond, 1)
	}
	wg.Wait()
}
