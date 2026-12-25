package dhcpv4

import (
	"bytes"
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
)

const (
	testDHCPOff = 28 // IPv4+UDP headers precede DHCP in test carriers.
	testXID     = 0x1000
	testToS     = ipv4.ToS(0x10)
)

var (
	testServer1   = [4]byte{192, 0, 2, 1}
	testServer2   = [4]byte{192, 0, 2, 2}
	testLeaseAddr = [4]byte{192, 0, 2, 50}
	testRelay     = [4]byte{198, 51, 100, 1}
	testStackAddr = [4]byte{10, 0, 0, 9} // Set as IP source by the stack before calling Client.
	testMAC       = [6]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe}
	testBroadcast = [4]byte{255, 255, 255, 255}
	testMask      = []byte{255, 255, 255, 0} // Of the lease in fabricated replies.
	testPrefix    = ipv4.PrefixFrom(testLeaseAddr, 24)
)

// clientTester drives a [Client] against fabricated server replies.
type clientTester struct {
	t   testing.TB
	cl  Client
	xid uint32
	buf [1024]byte
}

// clientMsg is a message sent by the client.
type clientMsg struct {
	msgType                        MessageType
	flags                          Flags
	tos                            ipv4.ToS
	ciaddr, ipSrc, ipDst           [4]byte
	reqAddr, serverID              []byte
	clientID, hostname, paramsList []byte
}

// serverMsg is a message to fabricate. Zero xid and chaddr are set to match the client.
type serverMsg struct {
	msgType  MessageType
	op       Op // Zero is OpReply.
	tos      ipv4.ToS
	xid      uint32
	chaddr   [6]byte
	yiaddr   [4]byte
	giaddr   [4]byte // Relay agent.
	serverID []byte
	mask     []byte // Subnet mask option data, omitted if nil.
	options  []byte // Appended raw.
}

func (ct *clientTester) begin(cfg RequestConfig) {
	ct.t.Helper()
	ct.xid = testXID
	cfg.ClientHardwareAddr = testMAC
	if err := ct.cl.BeginRequest(ct.xid, cfg); err != nil {
		ct.t.Fatal("begin request:", err)
	}
}

func (ct *clientTester) renew() {
	ct.t.Helper()
	ct.xid++
	if err := ct.cl.BeginRenew(ct.xid); err != nil {
		ct.t.Fatal("begin renew:", err)
	}
}

func (ct *clientTester) rebind() {
	ct.t.Helper()
	ct.xid++
	if err := ct.cl.BeginRebind(ct.xid); err != nil {
		ct.t.Fatal("begin rebind:", err)
	}
}

func (ct *clientTester) retransmit() {
	ct.t.Helper()
	state := ct.cl.State()
	if !ct.cl.Retransmit(ct.xid) {
		ct.t.Error("retransmit: ongoing exchange not recognized")
	}
	if ct.cl.State() != state {
		ct.t.Errorf("retransmit changed state from %s to %s", state, ct.cl.State())
	}
}

// send returns the next message of the client, which must be followed by silence.
func (ct *clientTester) send() (msg clientMsg) {
	ct.t.Helper()
	clear(ct.buf[:])
	ct.buf[0] = 0x45
	ifrm, _ := ipv4.NewFrame(ct.buf[:])
	*ifrm.SourceAddr() = testStackAddr
	n, err := ct.cl.Encapsulate(ct.buf[:], 0, testDHCPOff)
	if err != nil || n == 0 {
		ct.t.Fatalf("no message from client in state %s: n=%d err=%v", ct.cl.State(), n, err)
	}
	var silent [1024]byte
	if n, err := ct.cl.Encapsulate(silent[:], 0, testDHCPOff); n != 0 || err != nil {
		ct.t.Fatalf("client sent message twice in state %s: n=%d err=%v", ct.cl.State(), n, err)
	}
	frm, err := NewFrame(ct.buf[testDHCPOff : testDHCPOff+n])
	if err != nil {
		ct.t.Fatal(err)
	}
	if frm.XID() != ct.xid || frm.Op() != OpRequest || *frm.CHAddrAs6() != testMAC {
		ct.t.Errorf("bad header: xid=%#x op=%s chaddr=%x", frm.XID(), frm.Op(), *frm.CHAddrAs6())
	}
	msg.flags, msg.ciaddr = frm.Flags(), *frm.CIAddr()
	msg.ipSrc, msg.ipDst, msg.tos = *ifrm.SourceAddr(), *ifrm.DestinationAddr(), ifrm.ToS()
	err = frm.ForEachOption(func(_ int, opt OptNum, data []byte) error {
		switch opt {
		case OptMessageType:
			msg.msgType = MessageType(data[0])
		case OptRequestedIPaddress:
			msg.reqAddr = data
		case OptServerIdentification:
			msg.serverID = data
		case 61: // Client identifier as per RFC 2132.
			msg.clientID = data
		case OptHostName:
			msg.hostname = data
		case OptParameterRequestList:
			msg.paramsList = data
		}
		return nil
	})
	if err != nil {
		ct.t.Fatal("client options:", err)
	}
	return msg
}

// receive has the client receive a fabricated server message.
func (ct *clientTester) receive(msg serverMsg) error {
	clear(ct.buf[:])
	ct.buf[0] = 0x45
	ifrm, _ := ipv4.NewFrame(ct.buf[:])
	ifrm.SetToS(msg.tos)
	frm, _ := NewFrame(ct.buf[testDHCPOff:])
	frm.SetOp(OpReply)
	if msg.op != 0 {
		frm.SetOp(msg.op)
	}
	frm.SetHardware(1, 6, 0)
	frm.SetXID(ct.xid)
	if msg.xid != 0 {
		frm.SetXID(msg.xid)
	}
	*frm.CHAddrAs6() = testMAC
	if msg.chaddr != ([6]byte{}) {
		*frm.CHAddrAs6() = msg.chaddr
	}
	*frm.YIAddr() = msg.yiaddr
	*frm.GIAddr() = msg.giaddr
	frm.SetMagicCookie(MagicCookie)
	opts := frm.OptionsPayload()
	n := writeOption(opts, OptMessageType, byte(msg.msgType))
	if msg.serverID != nil {
		n += writeOption(opts[n:], OptServerIdentification, msg.serverID...)
	}
	if msg.mask != nil {
		n += writeOption(opts[n:], OptSubnetMask, msg.mask...)
	}
	n += copy(opts[n:], msg.options)
	opts[n] = byte(OptEnd)
	return ct.cl.Demux(ct.buf[:testDHCPOff+OptionsOffset+n+1], testDHCPOff)
}

func (ct *clientTester) mustReceive(msg serverMsg) {
	ct.t.Helper()
	if err := ct.receive(msg); err != nil {
		ct.t.Fatalf("receive %s in state %s: %v", msg.msgType, ct.cl.State(), err)
	}
}

func offerFrom(server [4]byte, options ...byte) serverMsg {
	return serverMsg{msgType: MsgOffer, yiaddr: testLeaseAddr, serverID: server[:], mask: testMask, options: options}
}

func ackFrom(server [4]byte, options ...byte) serverMsg {
	return serverMsg{msgType: MsgAck, yiaddr: testLeaseAddr, serverID: server[:], mask: testMask, options: options}
}

func nakFrom(server [4]byte) serverMsg {
	return serverMsg{msgType: MsgNack, serverID: server[:]}
}

// The following bring a zeroed client to the named point of an exchange.

func toSelecting(ct *clientTester) { ct.t.Helper(); ct.begin(RequestConfig{}); ct.send() }
func toOffered(ct *clientTester) {
	ct.t.Helper()
	toSelecting(ct)
	ct.mustReceive(offerFrom(testServer1))
}
func toRequesting(ct *clientTester) {
	ct.t.Helper()
	toOffered(ct)
	ct.send()
}
func toBound(ct *clientTester) {
	ct.t.Helper()
	toRequesting(ct)
	ct.mustReceive(ackFrom(testServer1))
}
func toRenewing(ct *clientTester)  { ct.t.Helper(); toBound(ct); ct.renew(); ct.send() }
func toRebinding(ct *clientTester) { ct.t.Helper(); toRenewing(ct); ct.rebind(); ct.send() }

func TestClient_Receive(t *testing.T) {
	with := func(msg serverMsg, modify func(*serverMsg)) serverMsg {
		modify(&msg)
		return msg
	}
	const drop = lneto.ErrPacketDrop
	unusable := errUnusableLease // Answer of the exchange with no address or subnet mask to use.
	tests := []struct {
		name       string
		start      func(*clientTester)
		msg        serverMsg
		wantErr    error
		wantState  ClientState
		wantServer [4]byte // Zero if client is to know of no server.
	}{
		{name: "selecting/offer", start: toSelecting, msg: offerFrom(testServer1), wantState: StateSelecting, wantServer: testServer1},
		{name: "selecting/ack", start: toSelecting, msg: ackFrom(testServer1), wantErr: drop, wantState: StateSelecting},
		{name: "selecting/nak", start: toSelecting, msg: nakFrom(testServer1), wantErr: drop, wantState: StateSelecting},
		{name: "selecting/offer no server id", start: toSelecting, wantErr: drop, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.serverID = nil })},
		{name: "selecting/offer no address", start: toSelecting, wantErr: unusable, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{} })},
		{name: "selecting/offer no mask", start: toSelecting, wantErr: unusable, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.mask = nil })},
		{name: "selecting/offer subnet broadcast address", start: toSelecting, wantErr: unusable, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{192, 0, 2, 255} })},
		{name: "selecting/offer loopback address", start: toSelecting, wantErr: unusable, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{127, 0, 0, 1} })},
		{name: "selecting/offer server address", start: toSelecting, wantErr: unusable, wantState: StateSelecting,
			msg: with(offerFrom(testServer1), func(m *serverMsg) { m.yiaddr = testServer1 })},
		{name: "selecting/second offer", start: toOffered, msg: offerFrom(testServer2), wantErr: drop, wantState: StateSelecting, wantServer: testServer1},

		{name: "requesting/ack", start: toRequesting, msg: ackFrom(testServer1), wantState: StateBound, wantServer: testServer1},
		{name: "requesting/ack no server id", start: toRequesting, wantState: StateBound, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.serverID = nil })},
		{name: "requesting/ack no address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{} })},
		{name: "requesting/ack no mask", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = nil })},
		{name: "requesting/ack zero mask", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = []byte{0, 0, 0, 0} })},
		{name: "requesting/ack mask with gap", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = []byte{255, 255, 255, 1} })},
		{name: "requesting/ack inverted mask", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = []byte{0, 0, 0, 255} })},
		{name: "requesting/ack short mask", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = []byte{255, 255, 255} })},
		{name: "requesting/ack second mask invalid", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: ackFrom(testServer1, byte(OptSubnetMask), 4, 255, 0, 255, 0)},
		{name: "requesting/ack subnet network address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{192, 0, 2, 0} })},
		{name: "requesting/ack subnet broadcast address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{192, 0, 2, 255} })},
		{name: "requesting/ack broadcast address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = testBroadcast })},
		{name: "requesting/ack multicast address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{224, 0, 0, 1} })},
		{name: "requesting/ack this network address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.yiaddr = [4]byte{0, 0, 0, 5} })},
		{name: "requesting/ack server address", start: toRequesting, wantErr: unusable, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.serverID, m.yiaddr = nil, testServer1 })},
		{name: "requesting/ack other server", start: toRequesting, msg: ackFrom(testServer2), wantErr: drop, wantState: StateRequesting, wantServer: testServer1},
		{name: "requesting/nak", start: toRequesting, msg: nakFrom(testServer1), wantState: StateClosed},
		{name: "requesting/nak other server", start: toRequesting, msg: nakFrom(testServer2), wantErr: drop, wantState: StateRequesting, wantServer: testServer1},
		{name: "requesting/nak no server id", start: toRequesting, msg: serverMsg{msgType: MsgNack}, wantErr: drop, wantState: StateRequesting, wantServer: testServer1},
		{name: "requesting/offer", start: toRequesting, msg: offerFrom(testServer1), wantErr: drop, wantState: StateRequesting, wantServer: testServer1},

		{name: "bound/duplicate ack", start: toBound, msg: ackFrom(testServer1), wantErr: drop, wantState: StateBound, wantServer: testServer1},
		{name: "bound/nak", start: toBound, msg: nakFrom(testServer1), wantErr: drop, wantState: StateBound, wantServer: testServer1},

		{name: "renewing/ack", start: toRenewing, msg: ackFrom(testServer1), wantState: StateBound, wantServer: testServer1},
		{name: "renewing/ack other server", start: toRenewing, msg: ackFrom(testServer2), wantErr: drop, wantState: StateRenewing, wantServer: testServer1},
		{name: "renewing/ack no mask", start: toRenewing, wantErr: unusable, wantState: StateRenewing, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.mask = nil })},
		{name: "renewing/nak", start: toRenewing, msg: nakFrom(testServer1), wantState: StateClosed},
		{name: "renewing/stale xid", start: toRenewing, wantErr: drop, wantState: StateRenewing, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.xid = testXID })},

		{name: "rebinding/ack", start: toRebinding, msg: ackFrom(testServer1), wantState: StateBound, wantServer: testServer1},
		{name: "rebinding/ack other server", start: toRebinding, msg: ackFrom(testServer2), wantState: StateBound, wantServer: testServer2},
		{name: "rebinding/ack other server address", start: toRebinding, wantErr: unusable, wantState: StateRebinding, wantServer: testServer1,
			msg: with(ackFrom(testServer2), func(m *serverMsg) { m.yiaddr = testServer2 })},
		{name: "rebinding/nak other server", start: toRebinding, msg: nakFrom(testServer2), wantState: StateClosed},

		{name: "other client", start: toRequesting, wantErr: drop, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.chaddr = [6]byte{1, 2, 3, 4, 5, 6} })},
		{name: "not a reply", start: toRequesting, wantErr: drop, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.op = OpRequest })},
		{name: "no message type", start: toRequesting, wantErr: drop, wantState: StateRequesting, wantServer: testServer1,
			msg: with(ackFrom(testServer1), func(m *serverMsg) { m.msgType = 0 })},
		{name: "truncated option", start: toRequesting, wantErr: lneto.ErrInvalidLengthField, wantState: StateRequesting, wantServer: testServer1,
			msg: ackFrom(testServer1, byte(OptRouter), 200, 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			tc.start(&ct)
			prevState, prevConnID := ct.cl.State(), ct.cl.ConnectionID().Load()
			err := ct.receive(tc.msg)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("got err %v, want %v", err, tc.wantErr)
			}
			if state, ok := ct.cl.Peek(ct.xid); !ok || state != tc.wantState {
				t.Errorf("got state %s ok=%v, want %s", state, ok, tc.wantState)
			}
			if server, ok := ct.cl.ServerAddr(); server != tc.wantServer || ok != (tc.wantServer != [4]byte{}) {
				t.Errorf("got server %v ok=%v, want %v", server, ok, tc.wantServer)
			}
			if addr := ct.cl.AssignedAddr(); tc.wantState == StateClosed && addr != (ipv4.Prefix{}) {
				t.Errorf("address %v kept after NAK", addr.NetipPrefix())
			} else if tc.wantState.HasIP() && addr != testPrefix {
				t.Errorf("got address %v, want %v", addr.NetipPrefix(), testPrefix.NetipPrefix())
			}
			// Stack registration must end along with the exchange and not before.
			wantEnd := prevState != tc.wantState && (tc.wantState == StateBound || tc.wantState == StateClosed)
			if ended := ct.cl.ConnectionID().Load() != prevConnID; ended != wantEnd {
				t.Errorf("registration ended=%v, want %v", ended, wantEnd)
			}
		})
	}
}

func TestClient_Send(t *testing.T) {
	var (
		anyAddr   [4]byte
		defaultID = append([]byte{1}, testMAC[:]...) // Ethernet hardware type and address.
		customID  = []byte("custom-id")
	)
	begin := func(cfg RequestConfig) func(*clientTester) {
		return func(ct *clientTester) {
			cfg.ClientID = slices.Clone(cfg.ClientID)
			ct.begin(cfg)
			clear(cfg.ClientID) // Client must own its identifier.
		}
	}
	// extended obtains a lease with cfg before start extends it.
	extended := func(cfg RequestConfig, extend ...func(*clientTester)) func(*clientTester) {
		return func(ct *clientTester) {
			begin(cfg)(ct)
			ct.send()
			ct.mustReceive(offerFrom(testServer1))
			ct.send()
			ct.mustReceive(ackFrom(testServer1))
			for _, fn := range extend {
				fn(ct)
			}
		}
	}
	tests := []struct {
		name  string
		start func(*clientTester)
		want  clientMsg
	}{
		{
			name: "discover", start: begin(RequestConfig{}),
			want: clientMsg{msgType: MsgDiscover, ipSrc: anyAddr, ipDst: testBroadcast, clientID: defaultID},
		},
		{
			name:  "discover all options",
			start: begin(RequestConfig{RequestedAddr: testLeaseAddr, Hostname: "host", ClientID: customID, Broadcast: true}),
			want: clientMsg{msgType: MsgDiscover, ipSrc: anyAddr, ipDst: testBroadcast, flags: FlagBroadcast,
				reqAddr: testLeaseAddr[:], clientID: customID, hostname: []byte("host")},
		},
		{
			name: "request", start: toOffered,
			want: clientMsg{msgType: MsgRequest, ipSrc: anyAddr, ipDst: testBroadcast, clientID: defaultID,
				reqAddr: testLeaseAddr[:], serverID: testServer1[:]},
		},
		{
			name: "request matches server ToS",
			start: func(ct *clientTester) {
				toSelecting(ct)
				offer := offerFrom(testServer1)
				offer.tos = testToS
				ct.mustReceive(offer)
			},
			want: clientMsg{msgType: MsgRequest, tos: testToS, ipSrc: anyAddr, ipDst: testBroadcast, clientID: defaultID,
				reqAddr: testLeaseAddr[:], serverID: testServer1[:]},
		},
		{
			name: "discover again",
			start: func(ct *clientTester) {
				begin(RequestConfig{RequestedAddr: testLeaseAddr, Hostname: "host", ClientID: customID, Broadcast: true})(ct)
				ct.send()
				ct.retransmit()
			},
			want: clientMsg{msgType: MsgDiscover, ipSrc: anyAddr, ipDst: testBroadcast, flags: FlagBroadcast,
				reqAddr: testLeaseAddr[:], clientID: customID, hostname: []byte("host")},
		},
		{
			name: "request again",
			start: func(ct *clientTester) {
				toSelecting(ct)
				offer := offerFrom(testServer1)
				offer.tos = testToS
				ct.mustReceive(offer)
				ct.send()
				ct.retransmit()
			},
			want: clientMsg{msgType: MsgRequest, tos: testToS, ipSrc: anyAddr, ipDst: testBroadcast, clientID: defaultID,
				reqAddr: testLeaseAddr[:], serverID: testServer1[:]},
		},
		{
			name: "renew", start: extended(RequestConfig{}, (*clientTester).renew),
			want: clientMsg{msgType: MsgRequest, ipSrc: testStackAddr, ipDst: testServer1, ciaddr: testLeaseAddr, clientID: defaultID},
		},
		{
			name:  "renew all options", // Server replies to ciaddr: no need for broadcast.
			start: extended(RequestConfig{RequestedAddr: testServer2, Hostname: "host", ClientID: customID, Broadcast: true}, (*clientTester).renew),
			want: clientMsg{msgType: MsgRequest, ipSrc: testStackAddr, ipDst: testServer1, ciaddr: testLeaseAddr, clientID: customID,
				hostname: []byte("host")},
		},
		{
			name: "renew retry", start: extended(RequestConfig{}, (*clientTester).renew, func(ct *clientTester) { ct.send() }, (*clientTester).renew),
			want: clientMsg{msgType: MsgRequest, ipSrc: testStackAddr, ipDst: testServer1, ciaddr: testLeaseAddr, clientID: defaultID},
		},
		{
			name: "rebind", start: extended(RequestConfig{}, (*clientTester).rebind),
			want: clientMsg{msgType: MsgRequest, ipSrc: testStackAddr, ipDst: testBroadcast, ciaddr: testLeaseAddr, clientID: defaultID},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			tc.start(&ct)
			got := ct.send()
			if got.msgType != tc.want.msgType || got.flags != tc.want.flags || got.ciaddr != tc.want.ciaddr ||
				got.ipSrc != tc.want.ipSrc || got.ipDst != tc.want.ipDst || got.tos != tc.want.tos {
				t.Errorf("header mismatch:\n got %+v\nwant %+v", got, tc.want)
			}
			if !bytes.Equal(got.reqAddr, tc.want.reqAddr) || !bytes.Equal(got.serverID, tc.want.serverID) ||
				!bytes.Equal(got.clientID, tc.want.clientID) || !bytes.Equal(got.hostname, tc.want.hostname) {
				t.Errorf("option mismatch:\n got %+v\nwant %+v", got, tc.want)
			}
			for _, opt := range []OptNum{OptSubnetMask, OptRouter, OptDNSServers} {
				if !bytes.Contains(got.paramsList, []byte{byte(opt)}) {
					t.Errorf("%s does not request option %q", got.msgType, opt)
				}
			}
		})
	}
}

// A retransmission is sent once, if at all, and is cancelled by the reply it is meant to obtain.
func TestClient_Retransmit(t *testing.T) {
	const drop, silence = lneto.ErrPacketDrop, MessageType(0)
	tests := []struct {
		name      string
		start     func(*clientTester)
		received  serverMsg // Arrives after Retransmit and before the client sends. None if zero.
		wantErr   error
		wantSent  MessageType
		wantState ClientState // After sending.
	}{
		{name: "init", start: func(ct *clientTester) { ct.begin(RequestConfig{}) }, wantSent: MsgDiscover, wantState: StateSelecting},
		{name: "selecting", start: toSelecting, wantSent: MsgDiscover, wantState: StateSelecting},
		{name: "selecting/offer", start: toSelecting, received: offerFrom(testServer1), wantSent: MsgRequest, wantState: StateRequesting},
		{name: "selecting/dropped ack", start: toSelecting, received: ackFrom(testServer1), wantErr: drop, wantSent: MsgDiscover, wantState: StateSelecting},
		{name: "offered", start: toOffered, wantSent: MsgRequest, wantState: StateRequesting},
		{name: "requesting", start: toRequesting, wantSent: MsgRequest, wantState: StateRequesting},
		{name: "requesting/ack", start: toRequesting, received: ackFrom(testServer1), wantSent: silence, wantState: StateBound},
		{name: "requesting/nak", start: toRequesting, received: nakFrom(testServer1), wantSent: silence, wantState: StateClosed},
		{name: "requesting/dropped offer", start: toRequesting, received: offerFrom(testServer2), wantErr: drop, wantSent: MsgRequest, wantState: StateRequesting},
		{name: "bound", start: toBound, wantSent: silence, wantState: StateBound},
		{name: "renewing", start: toRenewing, wantSent: silence, wantState: StateRenewing},
		{name: "rebinding", start: toRebinding, wantSent: silence, wantState: StateRebinding},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			tc.start(&ct)
			state := ct.cl.State()
			ct.retransmit()
			ct.retransmit()
			// A failed attempt to send has no effect.
			var short [testDHCPOff + OptionsOffset + 100]byte
			n, err := ct.cl.Encapsulate(short[:], 0, testDHCPOff)
			if tc.wantSent != silence && err != lneto.ErrShortBuffer || n != 0 || ct.cl.State() != state {
				t.Errorf("sending to short buffer: n=%d err=%v state=%s, want state %s", n, err, ct.cl.State(), state)
			}
			if tc.received.msgType != 0 {
				err = ct.receive(tc.received)
				if err != tc.wantErr {
					t.Errorf("receive %s: got err %v, want %v", tc.received.msgType, err, tc.wantErr)
				}
			}
			if tc.wantSent != silence {
				if got := ct.send().msgType; got != tc.wantSent {
					t.Errorf("client sent %s, want %s", got, tc.wantSent)
				}
			} else if n, _ := ct.cl.Encapsulate(ct.buf[:], 0, testDHCPOff); n != 0 {
				t.Errorf("client sent %d bytes with nothing to retransmit", n)
			}
			if ct.cl.State() != tc.wantState {
				t.Errorf("got state %s, want %s", ct.cl.State(), tc.wantState)
			}
		})
	}
}

func TestClient_RetransmitOtherExchange(t *testing.T) {
	tests := []struct {
		name  string
		start func(*clientTester)
		xid   uint32
	}{
		{name: "superseded", start: toSelecting, xid: testXID + 1},
		{name: "aborted", start: func(ct *clientTester) { toSelecting(ct); ct.cl.Abort() }, xid: testXID},
		{name: "none", start: func(ct *clientTester) {}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			tc.start(&ct)
			if ct.cl.Retransmit(tc.xid) {
				t.Error("retransmit succeeded")
			}
			if n, _ := ct.cl.Encapsulate(ct.buf[:], 0, testDHCPOff); n != 0 {
				t.Errorf("client sent %d bytes", n)
			}
		})
	}
}

func TestClient_Lease(t *testing.T) {
	type lease struct {
		router             [4]byte
		gateway            netip.Addr  // Relay agent. Invalid if none.
		addr               ipv4.Prefix // Zero is testPrefix.
		dns, ntp           [][4]byte
		renew, rebind, end uint32
	}
	option := func(opt OptNum, data ...byte) []byte {
		return append([]byte{byte(opt), byte(len(data))}, data...)
	}
	seconds := func(opt OptNum, v uint32) []byte {
		var dst [6]byte
		EncodeOption32(dst[:], opt, v)
		return dst[:]
	}
	// servers returns the n addresses base.1, base.2 ...
	servers := func(base byte, n int) (data []byte, addrs [][4]byte) {
		for i := range n {
			addr := [4]byte{base, 0, 0, byte(i + 1)}
			data = append(data, addr[:]...)
			addrs = append(addrs, addr)
		}
		return data, addrs
	}
	dns1, dns1Addrs := servers(10, 1)
	dns10, dns10Addrs := servers(20, 10)
	ntp10, ntp10Addrs := servers(30, 10)
	full := slices.Concat(option(OptRouter, testServer1[:]...), option(OptDNSServers, dns1...),
		seconds(OptIPAddressLeaseTime, 1000), seconds(OptRenewTimeValue, 300), seconds(OptRebindingTimeValue, 600))
	wantFull := lease{router: testServer1, dns: dns1Addrs, renew: 300, rebind: 600, end: 1000}
	tests := []struct {
		name              string
		offer, ack, renew []byte  // Options. Nil renew skips renewal.
		ackMask           []byte  // Nil is testMask.
		giaddr            [4]byte // Of ack.
		want              lease
	}{
		{name: "full", offer: full, ack: full, want: wantFull},
		{name: "ack overrides offer", offer: slices.Concat(option(OptRouter, testServer2[:]...), option(OptDNSServers, dns10...)), ack: full, want: wantFull},
		{name: "offer only is not leased", offer: full, ack: nil},
		{name: "renew and rebind omitted", ack: seconds(OptIPAddressLeaseTime, 3600), want: lease{end: 3600}},
		{name: "times are as sent", ack: slices.Concat(seconds(OptIPAddressLeaseTime, 3600), seconds(OptRenewTimeValue, 9000), seconds(OptRebindingTimeValue, 7200)),
			want: lease{renew: 9000, rebind: 7200, end: 3600}},
		{name: "infinite lease", ack: seconds(OptIPAddressLeaseTime, 0xffff_ffff), want: lease{end: 0xffff_ffff}},
		{name: "many servers", ack: slices.Concat(option(OptDNSServers, dns10...), option(OptNTPServersAddresses, ntp10...)),
			want: lease{dns: dns10Addrs[:maxDNSServers], ntp: ntp10Addrs[:maxNTPServers]}},
		{name: "many routers", ack: option(OptRouter, append(testServer1[:], testServer2[:]...)...), want: lease{router: testServer1}},
		{name: "bad address lengths", ack: slices.Concat(option(OptRouter, 1, 2, 3), option(OptDNSServers, 1, 2, 3, 4, 5), option(OptNTPServersAddresses, 1))},
		{name: "relay agent", giaddr: testRelay, want: lease{gateway: netip.AddrFrom4(testRelay)}},
		{name: "subnet mask", ackMask: []byte{255, 255, 254, 0}, want: lease{addr: ipv4.PrefixFrom(testLeaseAddr, 23)}},
		{name: "host subnet mask", ackMask: []byte{255, 255, 255, 255}, want: lease{addr: ipv4.PrefixFrom(testLeaseAddr, 32)}},
		{name: "ack mask overrides offer", offer: option(OptSubnetMask, 255, 255, 0, 0), want: lease{addr: testPrefix}},
		{name: "renewal replaces lease", ack: slices.Concat(full, option(OptNTPServersAddresses, ntp10...)),
			renew: slices.Concat(option(OptDNSServers, dns10...), seconds(OptIPAddressLeaseTime, 800)),
			want:  lease{dns: dns10Addrs[:maxDNSServers], end: 800}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			toSelecting(&ct)
			ct.mustReceive(offerFrom(testServer1, tc.offer...))
			ct.send()
			ack := ackFrom(testServer1, tc.ack...)
			ack.giaddr = tc.giaddr
			if tc.ackMask != nil {
				ack.mask = tc.ackMask
			}
			ct.mustReceive(ack)
			if tc.renew != nil {
				ct.renew()
				ct.send()
				ct.mustReceive(ackFrom(testServer1, tc.renew...))
			}
			var l Lease
			if !ct.cl.Lease(&l) {
				t.Fatal("no lease after ACK")
			} else if server, ok := l.ServerAddr(); !ok || server != testServer1 {
				t.Errorf("got server %v ok=%v, want %v", server, ok, testServer1)
			}
			got := lease{addr: l.Addr(), dns: l.AppendDNSServers(nil), ntp: l.AppendNTPServers(nil),
				renew: l.RenewalSeconds(), rebind: l.RebindingSeconds(), end: l.IPLeaseSeconds()}
			got.router, _ = l.RouterAddr()
			if gateway, ok := l.GatewayAddr(); ok {
				got.gateway = netip.AddrFrom4(gateway)
			}
			if l.NumDNSServers() != len(got.dns) || l.NumNTPServers() != len(got.ntp) {
				t.Errorf("got %d DNS and %d NTP servers, appended %d and %d", l.NumDNSServers(), l.NumNTPServers(), len(got.dns), len(got.ntp))
			}
			defer func() {
				ct.cl.Abort()
				if ct.cl.Lease(&l) || l != (Lease{}) {
					t.Errorf("after abort: got lease %+v", l)
				}
			}()
			if got.router != tc.want.router || got.gateway != tc.want.gateway || !slices.Equal(got.dns, tc.want.dns) || !slices.Equal(got.ntp, tc.want.ntp) {
				t.Errorf("addresses:\n got %+v\nwant %+v", got, tc.want)
			}
			if want := cmp.Or(tc.want.addr, testPrefix); got.addr != want {
				t.Errorf("got leased address %s, want %s", got.addr.NetipPrefix(), want.NetipPrefix())
			}
			if got.renew != tc.want.renew || got.rebind != tc.want.rebind || got.end != tc.want.end {
				t.Errorf("times:\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestLeaseTimes(t *testing.T) {
	const infinite = 0xffff_ffff
	tests := []struct {
		name                  string
		t1, t2, lease         uint32
		wantRenew, wantRebind uint32
	}{
		{name: "in order", t1: 300, t2: 600, lease: 1000, wantRenew: 300, wantRebind: 600},
		{name: "equal", t1: 1000, t2: 1000, lease: 1000, wantRenew: 1000, wantRebind: 1000},
		{name: "omitted", lease: 3600, wantRenew: 1800, wantRebind: 3150},
		{name: "T1 omitted", t2: 3000, lease: 3600, wantRenew: 1800, wantRebind: 3000},
		{name: "T1 omitted, T2 before half of lease", t2: 1000, lease: 3600, wantRenew: 1000, wantRebind: 1000},
		{name: "T2 omitted", t1: 300, lease: 3600, wantRenew: 300, wantRebind: 3150},
		{name: "T2 omitted, T1 past its default", t1: 3500, lease: 3600, wantRenew: 1800, wantRebind: 3150},
		{name: "T1 past T2", t1: 3000, t2: 1000, lease: 3600, wantRenew: 1000, wantRebind: 1000},
		{name: "T1 past lease", t1: 7200, t2: 3000, lease: 3600, wantRenew: 1800, wantRebind: 3000},
		{name: "T2 past lease", t1: 300, t2: 9000, lease: 3600, wantRenew: 300, wantRebind: 3150},
		{name: "both past lease", t1: 7200, t2: 9000, lease: 3600, wantRenew: 1800, wantRebind: 3150},
		{name: "infinite", lease: infinite, wantRenew: 0x7fff_ffff, wantRebind: 0xe000_0000},
		{name: "no lease time", t1: 300, t2: 600},
		{name: "shortest lease", lease: 1, wantRenew: 1, wantRebind: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			renew, rebind := LeaseTimes(tc.t1, tc.t2, tc.lease)
			if renew != tc.wantRenew || rebind != tc.wantRebind {
				t.Errorf("got renew=%d rebind=%d, want renew=%d rebind=%d", renew, rebind, tc.wantRenew, tc.wantRebind)
			}
		})
	}
}

func TestLeaseNext(t *testing.T) {
	const s, infinite = time.Second, 0xffff_ffff
	type times struct{ t1, t2, lease uint32 }
	hour := times{t1: 1800, t2: 3150, lease: 3600}
	tests := []struct {
		name     string
		state    ClientState
		times    times
		elapsed  time.Duration
		since    time.Duration // Last request to extend the lease.
		wantStep LeaseStep
		wantWait time.Duration
	}{
		{name: "bound", state: StateBound, times: hour, elapsed: 10 * s, since: 10 * s, wantStep: LeaseRenew, wantWait: 1790 * s},
		{name: "T1", state: StateBound, times: hour, elapsed: 1800 * s, since: 1800 * s, wantStep: LeaseRenew},
		{name: "T2 without renewing", state: StateBound, times: hour, elapsed: 3150 * s, since: 3150 * s, wantStep: LeaseRebind},
		{name: "expired without renewing", state: StateBound, times: hour, elapsed: 3600 * s, since: 3600 * s, wantStep: LeaseRestart},

		{name: "renewal sent", state: StateRenewing, times: hour, elapsed: 1800 * s, wantStep: LeaseRenew, wantWait: 1 * s},
		{name: "renewal unanswered", state: StateRenewing, times: hour, elapsed: 1820 * s, since: 20 * s, wantStep: LeaseRenew, wantWait: 20 * s},
		{name: "renewal about to be repeated", state: StateRenewing, times: hour, elapsed: 2465 * s, since: 665 * s, wantStep: LeaseRenew, wantWait: 10 * s},
		{name: "renewal repeated halfway to T2", state: StateRenewing, times: hour, elapsed: 2475 * s, since: 675 * s, wantStep: LeaseRenew},
		{name: "renewal repeated after a minute", state: StateRenewing, times: hour, elapsed: 3110 * s, since: 60 * s, wantStep: LeaseRenew},
		{name: "renewal within a minute", state: StateRenewing, times: hour, elapsed: 3109 * s, since: 59 * s, wantStep: LeaseRenew, wantWait: 1 * s},
		{name: "renewal within a minute of T2", state: StateRenewing, times: hour, elapsed: 3140 * s, since: 40 * s, wantStep: LeaseRenew, wantWait: 10 * s},
		{name: "T2 while renewing", state: StateRenewing, times: hour, elapsed: 3150 * s, since: 10 * s, wantStep: LeaseRebind},
		{name: "renewed past T2", state: StateRenewing, times: hour, elapsed: 3200 * s, since: 1 * s, wantStep: LeaseRebind},
		{name: "renewed early", state: StateRenewing, times: hour, elapsed: 1790 * s, since: 100 * s, wantStep: LeaseRenew, wantWait: 10 * s},
		{name: "expired while renewing", state: StateRenewing, times: hour, elapsed: 3601 * s, since: 900 * s, wantStep: LeaseRestart},

		{name: "rebind sent", state: StateRebinding, times: hour, elapsed: 3150 * s, wantStep: LeaseRebind, wantWait: 1 * s},
		{name: "rebind repeated halfway to expiry", state: StateRebinding, times: hour, elapsed: 3375 * s, since: 225 * s, wantStep: LeaseRebind},
		{name: "rebind near expiry", state: StateRebinding, times: hour, elapsed: 3595 * s, since: 15 * s, wantStep: LeaseRebind, wantWait: 5 * s},
		{name: "rebound early", state: StateRebinding, times: hour, elapsed: 1000 * s, since: 900 * s, wantStep: LeaseRebind, wantWait: 800 * s},
		{name: "rebound early, T1", state: StateRebinding, times: hour, elapsed: 1800 * s, since: 1700 * s, wantStep: LeaseRebind},
		{name: "rebound between T1 and T2", state: StateRebinding, times: hour, elapsed: 1820 * s, since: 20 * s, wantStep: LeaseRebind, wantWait: 20 * s},
		{name: "expired", state: StateRebinding, times: hour, elapsed: 3600 * s, since: 10 * s, wantStep: LeaseRestart},

		{name: "T1 and T2 omitted", state: StateBound, times: times{lease: 3600}, elapsed: 10 * s, since: 10 * s, wantStep: LeaseRenew, wantWait: 1790 * s},
		{name: "T1 past lease", state: StateBound, times: times{t1: 7200, t2: 9000, lease: 3600}, elapsed: 3150 * s, since: 3150 * s, wantStep: LeaseRebind},
		{name: "shortest lease", state: StateBound, times: times{lease: 1}, wantStep: LeaseRenew, wantWait: s},
		{name: "longest lease", state: StateBound, times: times{lease: infinite - 1}, wantStep: LeaseRenew, wantWait: (infinite - 1) / 2 * s},
		{name: "infinite", state: StateBound, times: times{lease: infinite}, elapsed: 3600 * s, since: 3600 * s, wantStep: LeaseKeep},
		{name: "infinite with T1 and T2", state: StateBound, times: times{t1: 1800, t2: 3150, lease: infinite}, elapsed: 3600 * s, since: 3600 * s, wantStep: LeaseKeep},
		{name: "no lease time", state: StateBound, times: times{t1: 1800, t2: 3150}, elapsed: 3600 * s, since: 3600 * s, wantStep: LeaseKeep},
		{name: "refused", state: StateClosed, wantStep: LeaseRestart},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			step, wait := LeaseNext(tc.state, tc.times.t1, tc.times.t2, tc.times.lease, tc.elapsed, tc.since)
			if step != tc.wantStep || wait != tc.wantWait {
				t.Errorf("got %s after %s, want %s after %s", step, wait, tc.wantStep, tc.wantWait)
			}
		})
	}
}

func TestRequestNext(t *testing.T) {
	const (
		s                 = time.Second
		early, mid uint32 = 0, 1 << 31 // Random values for the shortest wait and for the nominal one.
	)
	tests := []struct {
		name     string
		state    ClientState
		elapsed  time.Duration
		since    time.Duration // Message was last sent.
		random   uint32
		wantStep LeaseStep
		wantWait time.Duration // Until due, over successive calls.
	}{
		{name: "started", state: StateInit, random: mid, wantStep: LeaseAwait, wantWait: 1 * s},
		{name: "started, shortest wait", state: StateInit, random: early, wantStep: LeaseAwait, wantWait: 750 * time.Millisecond},
		{name: "waiting for offer", state: StateSelecting, elapsed: s / 4, since: s / 4, random: mid, wantStep: LeaseAwait, wantWait: 3 * s / 4},
		{name: "no offer", state: StateSelecting, elapsed: 1 * s, since: 1 * s, random: mid, wantStep: LeaseAwait},
		{name: "called late", state: StateSelecting, elapsed: 30 * s, since: 30 * s, random: mid, wantStep: LeaseAwait},
		{name: "sent again", state: StateSelecting, elapsed: 1 * s, random: mid, wantStep: LeaseAwait, wantWait: 2 * s},
		{name: "sent a third time", state: StateSelecting, elapsed: 3 * s, random: mid, wantStep: LeaseAwait, wantWait: 4 * s},
		{name: "second wait, shortest after shortest", state: StateSelecting, elapsed: 750 * time.Millisecond, random: early, wantStep: LeaseAwait, wantWait: 1500 * time.Millisecond},
		{name: "third wait after longest", state: StateSelecting, elapsed: 3750 * time.Millisecond, random: mid, wantStep: LeaseAwait, wantWait: 4 * s},
		{name: "longest wait", state: StateSelecting, elapsed: 1000 * s, since: 4 * s, random: mid, wantStep: LeaseAwait, wantWait: 60 * s},
		{name: "no server", state: StateSelecting, elapsed: 1000 * s, since: 64 * s, random: mid, wantStep: LeaseAwait},
		{name: "no answer to request", state: StateRequesting, elapsed: 3 * s, since: 2 * s, random: mid, wantStep: LeaseAwait},
		{name: "last wait for server", state: StateRequesting, elapsed: 100 * s, since: 37 * s, random: mid, wantStep: LeaseAwait, wantWait: 27 * s},
		{name: "server gone after offer", state: StateRequesting, elapsed: 127 * s, since: 64 * s, random: mid, wantStep: LeaseRestart},
		{name: "refused", state: StateClosed, random: mid, wantStep: LeaseRestart},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			step, wait := RequestNext(tc.state, tc.elapsed, tc.since, tc.random)
			var waited time.Duration
			for wait > 0 {
				if longest := max(tc.since+waited, s); wait > longest {
					t.Errorf("answer noticed after up to %s, want %s", wait, longest)
				}
				waited += wait
				_, wait = RequestNext(tc.state, tc.elapsed+waited, tc.since+waited, tc.random)
			}
			if step != tc.wantStep || waited != tc.wantWait {
				t.Errorf("got %s after %s, want %s after %s", step, waited, tc.wantStep, tc.wantWait)
			}
		})
	}
}

func TestClient_Begin(t *testing.T) {
	const newXID = 0xbeef
	request := func(cfg RequestConfig) func(*Client) error {
		return func(cl *Client) error { return cl.BeginRequest(newXID, cfg) }
	}
	renew := func(cl *Client) error { return cl.BeginRenew(newXID) }
	rebind := func(cl *Client) error { return cl.BeginRebind(newXID) }
	tests := []struct {
		name      string
		start     func(*clientTester) // Nil for zero value client.
		begin     func(*Client) error
		wantErr   error
		wantState ClientState // On success.
	}{
		{name: "request/first", begin: request(RequestConfig{}), wantState: StateInit},
		{name: "request/over active exchange", start: toRequesting, begin: request(RequestConfig{}), wantState: StateInit},
		{name: "request/over lease", start: toBound, begin: request(RequestConfig{}), wantState: StateInit},
		{name: "request/zero xid", start: toBound, begin: func(cl *Client) error { return cl.BeginRequest(0, RequestConfig{}) }, wantErr: lneto.ErrInvalidConfig},
		{name: "request/long client id", start: toBound, begin: request(RequestConfig{ClientID: make([]byte, 33)}), wantErr: lneto.ErrInvalidConfig},
		{name: "request/long hostname", start: toBound, begin: request(RequestConfig{Hostname: string(make([]byte, 37))}), wantErr: lneto.ErrInvalidConfig},

		{name: "renew/bound", start: toBound, begin: renew, wantState: StateRenewing},
		{name: "renew/again", start: toRenewing, begin: renew, wantState: StateRenewing},
		{name: "renew/rebinding", start: toRebinding, begin: renew, wantErr: lneto.ErrBadState},
		{name: "renew/no lease", start: toRequesting, begin: renew, wantErr: lneto.ErrBadState},
		{name: "renew/zero value", begin: renew, wantErr: lneto.ErrBadState},
		{name: "renew/zero xid", start: toBound, begin: func(cl *Client) error { return cl.BeginRenew(0) }, wantErr: lneto.ErrInvalidConfig},

		{name: "rebind/bound", start: toBound, begin: rebind, wantState: StateRebinding},
		{name: "rebind/renewing", start: toRenewing, begin: rebind, wantState: StateRebinding},
		{name: "rebind/again", start: toRebinding, begin: rebind, wantState: StateRebinding},
		{name: "rebind/no lease", start: toOffered, begin: rebind, wantErr: lneto.ErrBadState},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := clientTester{t: t}
			if tc.start != nil {
				tc.start(&ct)
			}
			prevState, prevConnID := ct.cl.State(), ct.cl.ConnectionID().Load()
			err := tc.begin(&ct.cl)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
			newRegistration := ct.cl.ConnectionID().Load() != prevConnID
			if tc.wantErr != nil {
				// Failure must not disturb the ongoing exchange nor the lease.
				if ct.cl.State() != prevState || newRegistration {
					t.Errorf("client changed on error: state %s->%s, new registration=%v", prevState, ct.cl.State(), newRegistration)
				}
				return
			}
			if state, ok := ct.cl.Peek(newXID); !ok || state != tc.wantState {
				t.Errorf("got state %s ok=%v, want %s", state, ok, tc.wantState)
			}
			if _, ok := ct.cl.Peek(ct.xid); ok {
				t.Error("superseded exchange still active")
			}
			if !newRegistration {
				t.Error("previous registration still valid")
			}
			if ok := ct.cl.AssignedAddr().IsValid(); ok != tc.wantState.HasIP() {
				t.Errorf("address assigned=%v in state %s", ok, tc.wantState)
			}
		})
	}
}

func TestClient_Abort(t *testing.T) {
	for _, start := range []func(*clientTester){toSelecting, toBound, toRenewing} {
		ct := clientTester{t: t}
		start(&ct)
		prevConnID := ct.cl.ConnectionID().Load()
		ct.cl.Abort()
		if _, ok := ct.cl.Peek(ct.xid); ok {
			t.Error("exchange active after abort")
		}
		if _, ok := ct.cl.Peek(0); ok {
			t.Error("zero xid is never an exchange")
		}
		if ct.cl.AssignedAddr().IsValid() || ct.cl.State() != StateClosed {
			t.Errorf("lease kept after abort: state %s", ct.cl.State())
		}
		if ct.cl.ConnectionID().Load() == prevConnID {
			t.Error("registration valid after abort")
		}
	}
}

func TestClient_ZeroAlloc(t *testing.T) {
	ct := clientTester{t: t}
	options := append([]byte{byte(OptDNSServers), 40}, make([]byte, 40)...)
	allocs := testing.AllocsPerRun(10, func() {
		ct.cl = Client{}
		cfg := RequestConfig{ClientHardwareAddr: testMAC, Hostname: "host"}
		ct.xid = testXID
		n1, _ := 0, ct.cl.BeginRequest(ct.xid, cfg)
		for _, reply := range []serverMsg{offerFrom(testServer1, options...), ackFrom(testServer1, options...)} {
			n, _ := ct.cl.Encapsulate(ct.buf[:], -1, 0)
			n1 += n
			ct.receive(reply)
		}
		if n1 == 0 || ct.cl.State() != StateBound {
			t.Fatal("no lease obtained")
		}
	})
	if allocs != 0 {
		t.Errorf("got %v allocations over a full exchange, want 0", allocs)
	}
}
