package dhcpv4

import (
	"math"
	"slices"
	"testing"

	"github.com/soypat/lneto/ipv4"
)

func testServerConfig(svAddr [4]byte) ServerConfig {
	return ServerConfig{
		ServerAddr:  svAddr,
		LeaseConfig: LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600},
	}
}

// serverTester connects a [Client] to a [Server] over Ethernet+IPv4+UDP carriers.
type serverTester struct {
	t   testing.TB
	sv  Server
	cl  Client
	buf [1024]byte
}

// serverReply is the addressing of a reply sent by the server.
type serverReply struct {
	msgType MessageType
	xid     uint32
	flags   Flags
	yiaddr  [4]byte
	ipDst   [4]byte
	ethDst  [6]byte
}

// request has the server receive the pending message of the client after modify, which can be nil.
func (st *serverTester) request(modify func(Frame)) error {
	st.t.Helper()
	clear(st.buf[:])
	st.buf[14] = 0x45
	n, err := st.cl.Encapsulate(st.buf[:], 14, 14+testDHCPOff)
	if err != nil || n == 0 {
		st.t.Fatalf("no message from client in state %s: n=%d err=%v", st.cl.State(), n, err)
	}
	msg := st.buf[14 : 14+testDHCPOff+n]
	if modify != nil {
		frm, _ := NewFrame(msg[testDHCPOff:])
		modify(frm)
	}
	return st.sv.Demux(msg, testDHCPOff)
}

// reply returns the pending message of the server, ok=false if there is none. It is left in st.buf.
func (st *serverTester) reply() (got serverReply, ok bool) {
	st.t.Helper()
	clear(st.buf[:])
	st.buf[14] = 0x45
	n, err := st.sv.Encapsulate(st.buf[:], 14, 14+testDHCPOff)
	if err != nil {
		st.t.Fatal("server encapsulate:", err)
	} else if n == 0 {
		return got, false
	}
	ifrm, _ := ipv4.NewFrame(st.buf[14:])
	frm, _ := NewFrame(st.buf[14+testDHCPOff:])
	got = serverReply{xid: frm.XID(), flags: frm.Flags(), yiaddr: *frm.YIAddr(), ipDst: *ifrm.DestinationAddr(), ethDst: [6]byte(st.buf[:6])}
	frm.ForEachOption(func(_ int, opt OptNum, data []byte) error {
		if opt == OptMessageType {
			got.msgType = MessageType(data[0])
		}
		return nil
	})
	return got, true
}

// exchange has the client send its pending message and receive the reply to it, which is returned.
func (st *serverTester) exchange(modify func(Frame)) serverReply {
	st.t.Helper()
	if err := st.request(modify); err != nil {
		st.t.Fatal("server demux:", err)
	}
	got, ok := st.reply()
	if !ok {
		st.t.Fatal("no reply from server")
	} else if err := st.cl.Demux(st.buf[14:], testDHCPOff); err != nil {
		st.t.Fatal("client demux:", err)
	}
	return got
}

// bind obtains a lease.
func (st *serverTester) bind(cfg RequestConfig) {
	st.t.Helper()
	if err := st.sv.Configure(testServerConfig(testServer1)); err != nil {
		st.t.Fatal(err)
	}
	cfg.ClientHardwareAddr = testMAC
	if err := st.cl.BeginRequest(testXID, cfg); err != nil {
		st.t.Fatal(err)
	}
	st.exchange(nil)
	st.exchange(nil)
	if st.cl.State() != StateBound {
		st.t.Fatalf("no lease: state %s", st.cl.State())
	}
}

func TestServer_ExtendLease(t *testing.T) {
	const newXID = testXID + 10
	tests := []struct {
		name    string
		begin   func(*Client, uint32) error
		lost    int         // Requests answered by the server before newXID which never reach the client.
		queued  int         // Requests received by the server before newXID which are not yet answered.
		modify  func(Frame) // Nil leaves client request as is.
		wantErr bool
	}{
		{name: "renew", begin: (*Client).BeginRenew},
		{name: "rebind", begin: (*Client).BeginRebind},
		{name: "renew after lost replies", begin: (*Client).BeginRenew, lost: 2},
		{name: "renew while reply pending", begin: (*Client).BeginRenew, queued: 2},
		{name: "address of other client", begin: (*Client).BeginRenew, wantErr: true,
			modify: func(frm Frame) { frm.CIAddr()[3]++ }},
		{name: "no address", begin: (*Client).BeginRenew, wantErr: true,
			modify: func(frm Frame) { *frm.CIAddr() = [4]byte{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := serverTester{t: t}
			st.bind(RequestConfig{})
			addr := st.cl.AssignedAddr().Addr()
			for i := range tc.lost + tc.queued {
				if err := tc.begin(&st.cl, testXID+1+uint32(i)); err != nil {
					t.Fatal(err)
				} else if err = st.request(nil); err != nil {
					t.Fatal("server demux:", err)
				}
				if i < tc.lost {
					if _, ok := st.reply(); !ok {
						t.Fatal("no reply from server")
					}
				}
			}
			if err := tc.begin(&st.cl, newXID); err != nil {
				t.Fatal(err)
			}
			err := st.request(tc.modify)
			if (err != nil) != tc.wantErr {
				t.Fatalf("got err %v, want error=%v", err, tc.wantErr)
			}
			got, ok := st.reply()
			if tc.wantErr {
				if ok {
					t.Errorf("unexpected reply %+v", got)
				}
				return
			}
			want := serverReply{msgType: MsgAck, xid: newXID, yiaddr: addr, ipDst: addr, ethDst: testMAC}
			if !ok || got != want {
				t.Fatalf("ok=%v\n got %+v\nwant %+v", ok, got, want)
			}
			if err := st.cl.Demux(st.buf[14:], testDHCPOff); err != nil || st.cl.State() != StateBound {
				t.Errorf("lease not extended: state=%s err=%v", st.cl.State(), err)
			}
			if got, ok := st.reply(); ok {
				t.Errorf("more than one reply pending: %+v", got)
			}
		})
	}
}

func TestServer_BroadcastReply(t *testing.T) {
	var (
		ethBroadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		setFlag      = func(frm Frame) { frm.SetFlags(FlagBroadcast) }
	)
	for _, broadcast := range []bool{false, true} {
		st := serverTester{t: t}
		st.sv.Configure(testServerConfig(testServer1))
		st.cl.BeginRequest(testXID, RequestConfig{ClientHardwareAddr: testMAC, Broadcast: broadcast})
		for _, msgType := range []MessageType{MsgOffer, MsgAck} {
			got := st.exchange(nil)
			want := serverReply{msgType: msgType, xid: testXID, yiaddr: got.yiaddr, ipDst: got.yiaddr, ethDst: testMAC}
			if broadcast {
				want.flags, want.ipDst, want.ethDst = FlagBroadcast, testBroadcast, ethBroadcast
			}
			if got != want {
				t.Errorf("broadcast=%v:\n got %+v\nwant %+v", broadcast, got, want)
			}
		}
		// Client with an address is always sent unicast.
		st.cl.BeginRenew(testXID + 1)
		got := st.exchange(setFlag)
		want := serverReply{msgType: MsgAck, xid: testXID + 1, yiaddr: got.yiaddr, ipDst: got.yiaddr, ethDst: testMAC}
		if got != want {
			t.Errorf("renewal, broadcast=%v:\n got %+v\nwant %+v", broadcast, got, want)
		}
	}
}

// setOption returns a request modifier that overwrites the data of option opt.
func setOption(opt OptNum, data ...byte) func(Frame) {
	return func(frm Frame) {
		frm.ForEachOption(func(_ int, got OptNum, dst []byte) error {
			if got == opt {
				copy(dst, data)
			}
			return nil
		})
	}
}

func TestServer_Request(t *testing.T) {
	var (
		offered  = [4]byte{192, 0, 2, 40}
		otherMAC = [6]byte{2, 0, 0, 0, 0, 1}
		// Modifiers of the request.
		otherAddr       = setOption(OptRequestedIPaddress, 192, 0, 2, 41)
		otherClientAddr = func(frm Frame) { *frm.CIAddr() = [4]byte{192, 0, 2, 41} }
		otherServer     = setOption(OptServerIdentification, testServer2[:]...)
		pastOtherServer = func(frm Frame) { otherServer(frm); frm.SetXID(testXID - 1) }
	)
	tests := []struct {
		name string
		// The server receives the client request for its offer once per element, which modifies it if not nil.
		received []func(Frame)
		wantAck  []bool // For each received.
		wantFree bool   // Address is offered to the next client that asks for it.
	}{
		{name: "accepted", received: []func(Frame){nil}, wantAck: []bool{true}},
		{name: "retransmitted after lost ack", received: []func(Frame){nil, nil}, wantAck: []bool{true, true}},
		{name: "declined", received: []func(Frame){otherServer}, wantAck: []bool{false}, wantFree: true},
		{name: "declined in past exchange", received: []func(Frame){pastOtherServer, nil}, wantAck: []bool{false, true}},
		{name: "other server after ack", received: []func(Frame){nil, otherServer}, wantAck: []bool{true, false}},
		{name: "address not offered", received: []func(Frame){otherAddr, nil}, wantAck: []bool{false, true}},
		{name: "address not leased", received: []func(Frame){nil, otherClientAddr}, wantAck: []bool{true, false}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := serverTester{t: t}
			st.sv.Configure(testServerConfig(testServer1))
			st.cl.BeginRequest(testXID, RequestConfig{ClientHardwareAddr: testMAC, RequestedAddr: offered})
			st.exchange(nil)
			var request [1024]byte
			n, err := st.cl.Encapsulate(request[:], -1, testDHCPOff)
			if err != nil || n == 0 {
				t.Fatalf("no request from client: n=%d err=%v", n, err)
			}
			for i, modify := range tc.received {
				msg := slices.Clone(request[:testDHCPOff+n])
				if modify != nil {
					frm, _ := NewFrame(msg[testDHCPOff:])
					modify(frm)
				}
				err = st.sv.Demux(msg, testDHCPOff)
				got, ok := st.reply()
				if ok != tc.wantAck[i] {
					t.Fatalf("request %d: got reply=%v, want %v (demux err=%v)", i, ok, tc.wantAck[i], err)
				} else if ok && (got.msgType != MsgAck || got.xid != testXID || got.yiaddr != offered) {
					t.Errorf("request %d: got %+v, want ACK for %v", i, got, offered)
				}
			}
			st.cl.BeginRequest(testXID+1, RequestConfig{ClientHardwareAddr: otherMAC, RequestedAddr: offered})
			if got := st.exchange(nil); (got.yiaddr == offered) != tc.wantFree {
				t.Errorf("next client offered %v, want %v free=%v", got.yiaddr, offered, tc.wantFree)
			}
		})
	}
}

func TestServer_Discover(t *testing.T) {
	tests := []struct {
		name      string
		op        Op
		cookie    uint32
		numParams int // Length of parameter request list.
		wantOffer bool
	}{
		{name: "valid", op: OpRequest, cookie: MagicCookie, numParams: 8, wantOffer: true},
		{name: "many parameters", op: OpRequest, cookie: MagicCookie, numParams: 255, wantOffer: true},
		{name: "reply of other server", op: OpReply, cookie: MagicCookie, numParams: 8},
		{name: "not DHCP", op: OpRequest, numParams: 8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := serverTester{t: t}
			st.sv.Configure(testServerConfig(testServer1))
			var msg [1024]byte
			frm, _ := NewFrame(msg[testDHCPOff:])
			frm.SetOp(tc.op)
			frm.SetHardware(1, 6, 0)
			frm.SetXID(testXID)
			*frm.CHAddrAs6() = testMAC
			frm.SetMagicCookie(tc.cookie)
			opts := frm.OptionsPayload()
			n := writeOption(opts, OptMessageType, byte(MsgDiscover))
			n += writeOption(opts[n:], OptParameterRequestList, make([]byte, tc.numParams)...)
			opts[n] = byte(OptEnd)
			err := st.sv.Demux(msg[:testDHCPOff+OptionsOffset+n+1], testDHCPOff)
			if (err == nil) != tc.wantOffer {
				t.Errorf("got err %v, want error=%v", err, !tc.wantOffer)
			}
			if got, ok := st.reply(); ok != tc.wantOffer || ok && got.msgType != MsgOffer {
				t.Errorf("got reply=%v %+v, want offer=%v", ok, got, tc.wantOffer)
			}
		})
	}
}

// Replies carry the relay agent of the request they answer, not the router, see RFC 2131 table 3.
func TestServer_RelayAgent(t *testing.T) {
	for _, relay := range [][4]byte{{}, testRelay} {
		st := serverTester{t: t}
		cfg := testServerConfig(testServer1)
		cfg.LeaseConfig.Router = testServer2
		st.sv.Configure(cfg)
		st.cl.BeginRequest(testXID, RequestConfig{ClientHardwareAddr: testMAC})
		for range 2 {
			msgType := st.exchange(func(frm Frame) { *frm.GIAddr() = relay }).msgType
			frm, _ := NewFrame(st.buf[14+testDHCPOff:])
			if got := *frm.GIAddr(); got != relay {
				t.Errorf("%s: got relay agent %v, want %v", msgType, got, relay)
			}
		}
		var l Lease
		st.cl.Lease(&l)
		if router, _ := l.RouterAddr(); router != cfg.LeaseConfig.Router {
			t.Errorf("got router %v, want %v", router, cfg.LeaseConfig.Router)
		}
	}
}

func TestServer_Release(t *testing.T) {
	addr := testServer1
	addr[3] += 40
	otherMAC := testMAC
	otherMAC[5]++
	tests := []struct {
		name      string
		exchanges int     // Messages of the client answered before release.
		queued    bool    // Client has one more message which is not yet answered.
		next      [6]byte // Client asking for the address after release.
		wantErr   bool
	}{
		{name: "unknown client", next: testMAC, wantErr: true},
		{name: "offer pending", queued: true, next: otherMAC},
		{name: "offered", exchanges: 1, next: otherMAC},
		{name: "ack pending", exchanges: 1, queued: true, next: otherMAC},
		{name: "bound", exchanges: 2, next: otherMAC},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := serverTester{t: t}
			st.sv.Configure(testServerConfig(testServer1))
			cfg := RequestConfig{ClientHardwareAddr: testMAC, RequestedAddr: addr}
			st.cl.BeginRequest(testXID, cfg)
			for range tc.exchanges {
				st.exchange(nil)
			}
			if tc.queued {
				if err := st.request(nil); err != nil {
					t.Fatal("server demux:", err)
				}
			}

			st.cl.BeginRequest(testXID+1, cfg)
			err := st.request(func(frm Frame) { // Client does not send releases.
				*frm.CIAddr() = addr
				frm.ForEachOption(func(_ int, opt OptNum, data []byte) error {
					if opt == OptMessageType {
						data[0] = byte(MsgRelease)
					}
					return nil
				})
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("got err %v, want error=%v", err, tc.wantErr)
			}
			if got, ok := st.reply(); ok {
				t.Errorf("reply after release: %+v", got)
			}

			cfg.ClientHardwareAddr = tc.next
			st.cl.BeginRequest(testXID+2, cfg)
			if got := st.exchange(nil); got.msgType != MsgOffer || got.yiaddr != addr {
				t.Errorf("after release got %s of %v, want offer of %v", got.msgType, got.yiaddr, addr)
			}
		})
	}
}

func TestServer_LeaseTimes(t *testing.T) {
	const infinite = math.MaxUint32
	tests := []struct {
		lease                          uint32
		wantRenew, wantRebind, wantEnd uint32
	}{
		{lease: 7200, wantRenew: 3600, wantRebind: 6300, wantEnd: 7200},
		{lease: 800_000_000, wantRenew: 400_000_000, wantRebind: 700_000_000, wantEnd: 800_000_000},
		{lease: infinite, wantRenew: infinite / 2, wantRebind: 0xe000_0000, wantEnd: infinite},
	}
	for _, tc := range tests {
		st := serverTester{t: t}
		cfg := testServerConfig(testServer1)
		cfg.LeaseConfig.LeaseSeconds = tc.lease
		st.sv.Configure(cfg)
		st.cl.BeginRequest(testXID, RequestConfig{ClientHardwareAddr: testMAC})
		st.exchange(nil)
		st.exchange(nil)
		var l Lease
		st.cl.Lease(&l)
		renew, rebind, end := l.RenewalSeconds(), l.RebindingSeconds(), l.IPLeaseSeconds()
		if renew != tc.wantRenew || rebind != tc.wantRebind || end != tc.wantEnd {
			t.Errorf("lease %d: got T1=%d T2=%d end=%d, want T1=%d T2=%d end=%d",
				tc.lease, renew, rebind, end, tc.wantRenew, tc.wantRebind, tc.wantEnd)
		}
	}
}

// TestServerMultipleClients verifies the server can handle multiple clients
// going through the full DORA flow independently.
func TestServerMultipleClients(t *testing.T) {
	svAddr := [4]byte{192, 168, 1, 1}
	var sv Server
	sv.Configure(testServerConfig(svAddr))

	const nClients = 3
	var clients [nClients]Client
	var bufs [nClients][1024]byte

	for i := range clients {
		err := clients[i].BeginRequest(uint32(100+i), RequestConfig{
			ClientHardwareAddr: [6]byte{0, 0, 0, 0, 0, byte(i + 1)},
			Hostname:           "host",
			ClientID:           []byte{byte(i + 1)},
		})
		if err != nil {
			t.Fatalf("client %d BeginRequest: %v", i, err)
		}
	}

	// Phase 1: All clients send DISCOVER.
	for i := range clients {
		n, err := clients[i].Encapsulate(bufs[i][:], -1, 0)
		if err != nil {
			t.Fatalf("client %d discover encapsulate: %v", i, err)
		}
		err = sv.Demux(bufs[i][:n], 0)
		if err != nil {
			t.Fatalf("client %d discover demux: %v", i, err)
		}
	}

	// Route server responses to the correct client by XID (map iteration is non-deterministic).
	clientByXID := make(map[uint32]int)
	for i := range clients {
		clientByXID[uint32(100+i)] = i
	}

	// Phase 2: Server sends all OFFERs, clients receive.
	var assignedAddrs [nClients][4]byte
	for range clients {
		var buf [1024]byte
		n, err := sv.Encapsulate(buf[:], -1, 0)
		if err != nil {
			t.Fatalf("offer encapsulate: %v", err)
		} else if n == 0 {
			t.Fatal("no offer from server")
		}
		frm, _ := NewFrame(buf[:n])
		ci := clientByXID[frm.XID()]
		assignedAddrs[ci] = *frm.YIAddr()
		err = clients[ci].Demux(buf[:n], 0)
		if err != nil {
			t.Fatalf("client %d offer demux: %v", ci, err)
		}
	}

	// Phase 3: All clients send REQUEST.
	for i := range clients {
		n, err := clients[i].Encapsulate(bufs[i][:], -1, 0)
		if err != nil {
			t.Fatalf("client %d request encapsulate: %v", i, err)
		} else if n == 0 {
			t.Fatalf("client %d: no request data", i)
		}
		err = sv.Demux(bufs[i][:n], 0)
		if err != nil {
			t.Fatalf("client %d request demux: %v", i, err)
		}
	}

	// Phase 4: Server sends all ACKs, clients receive.
	for range clients {
		var buf [1024]byte
		n, err := sv.Encapsulate(buf[:], -1, 0)
		if err != nil {
			t.Fatalf("ack encapsulate: %v", err)
		} else if n == 0 {
			t.Fatal("no ack from server")
		}
		frm, _ := NewFrame(buf[:n])
		ci := clientByXID[frm.XID()]
		err = clients[ci].Demux(buf[:n], 0)
		if err != nil {
			t.Fatalf("client %d ack demux: %v", ci, err)
		}
		if clients[ci].State() != StateBound {
			t.Errorf("client %d: want StateBound, got %s", ci, clients[ci].State())
		}
	}

	// All assigned addresses must be unique.
	for i := range nClients {
		for j := i + 1; j < nClients; j++ {
			if assignedAddrs[i] == assignedAddrs[j] {
				t.Errorf("clients %d and %d got same address %v", i, j, assignedAddrs[i])
			}
		}
	}
}

// TestServerSequentialAddressAllocation verifies that the server allocates
// addresses sequentially starting from serverAddr+1.
func TestServerSequentialAddressAllocation(t *testing.T) {
	svAddr := [4]byte{192, 168, 1, 1}
	var sv Server
	sv.Configure(testServerConfig(svAddr))

	// Build raw DISCOVER frames for two clients.
	for i := range byte(2) {
		var buf [512]byte
		frm, _ := NewFrame(buf[:])
		frm.ClearHeader()
		frm.SetOp(OpRequest)
		frm.SetHardware(1, 6, 0)
		frm.SetXID(uint32(200 + i))
		frm.SetSecs(1)
		copy(frm.CHAddrAs6()[:], []byte{0, 0, 0, 0, 0, 10 + i})
		frm.SetMagicCookie(MagicCookie)
		opts := buf[OptionsOffset:]
		n := writeOption(opts, OptMessageType, byte(MsgDiscover))
		n += writeOption(opts[n:], OptClientIdentifier, 10+i)
		opts[n] = byte(OptEnd)
		n++

		err := sv.Demux(buf[:OptionsOffset+n], 0)
		if err != nil {
			t.Fatalf("discover %d: %v", i, err)
		}
	}

	// Encapsulate both OFFERs and verify addresses are in expected range.
	var seen [2][4]byte
	for i := range byte(2) {
		var buf [512]byte
		n, err := sv.Encapsulate(buf[:], -1, 0)
		if err != nil {
			t.Fatalf("offer %d encapsulate: %v", i, err)
		} else if n == 0 {
			t.Fatalf("offer %d: no data", i)
		}
		frm, _ := NewFrame(buf[:n])
		seen[i] = *frm.YIAddr()
		if seen[i][0] != 192 || seen[i][1] != 168 || seen[i][2] != 1 {
			t.Errorf("offer %d: unexpected subnet in %v", i, seen[i])
		}
		if seen[i][3] != 2 && seen[i][3] != 3 {
			t.Errorf("offer %d: expected .2 or .3, got .%d", i, seen[i][3])
		}
	}
	if seen[0] == seen[1] {
		t.Errorf("both offers got same address %v", seen[0])
	}
}

// TestServerOfferContainsOptions verifies that server OFFER responses
// contain the expected DHCP options from the ServerConfig.
func TestServerOfferContainsOptions(t *testing.T) {
	svAddr := [4]byte{192, 168, 1, 1}
	gwAddr := [4]byte{192, 168, 1, 254}
	dnsAddr := [4]byte{8, 8, 8, 8}
	var sv Server
	sv.Configure(ServerConfig{
		ServerAddr: svAddr,
		LeaseConfig: LeaseConfig{
			Router:       gwAddr,
			DNS:          [][4]byte{dnsAddr},
			SubnetBits:   24,
			LeaseSeconds: 7200,
		},
	})

	var cl Client
	err := cl.BeginRequest(500, RequestConfig{
		ClientHardwareAddr: [6]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe},
	})
	if err != nil {
		t.Fatal(err)
	}

	var buf [1024]byte
	n, err := cl.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = sv.Demux(buf[:n], 0)
	if err != nil {
		t.Fatal(err)
	}

	n, err = sv.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	frm, _ := NewFrame(buf[:n])

	var gotServerID, gotRouter, gotSubnet, gotDNS [4]byte
	var gotLease, gotRenew, gotRebind uint32
	var foundServerID, foundRouter, foundSubnet, foundDNS, foundLease bool
	var routerAt, subnetAt int
	frm.ForEachOption(func(off int, opt OptNum, data []byte) error {
		switch opt {
		case OptServerIdentification:
			if len(data) == 4 {
				foundServerID = true
				copy(gotServerID[:], data)
			}
		case OptRouter:
			if len(data) == 4 {
				foundRouter = true
				copy(gotRouter[:], data)
				routerAt = off
			}
		case OptSubnetMask:
			if len(data) == 4 {
				foundSubnet = true
				copy(gotSubnet[:], data)
				subnetAt = off
			}
		case OptDNSServers:
			if len(data) == 4 {
				foundDNS = true
				copy(gotDNS[:], data)
			}
		case OptIPAddressLeaseTime:
			if len(data) == 4 {
				foundLease = true
				gotLease = maybeU32(data)
			}
		case OptRenewTimeValue:
			gotRenew = maybeU32(data)
		case OptRebindingTimeValue:
			gotRebind = maybeU32(data)
		}
		return nil
	})
	if !foundServerID || gotServerID != svAddr {
		t.Errorf("server ID: found=%v got=%v want=%v", foundServerID, gotServerID, svAddr)
	}
	if !foundRouter || gotRouter != gwAddr {
		t.Errorf("router: found=%v got=%v want=%v", foundRouter, gotRouter, gwAddr)
	}
	if !foundSubnet || gotSubnet != [4]byte{255, 255, 255, 0} {
		t.Errorf("subnet: found=%v got=%v want=255.255.255.0", foundSubnet, gotSubnet)
	} else if subnetAt > routerAt {
		t.Error("subnet mask after router, see RFC 2132 section 3.3")
	}
	if !foundDNS || gotDNS != dnsAddr {
		t.Errorf("DNS: found=%v got=%v want=%v", foundDNS, gotDNS, dnsAddr)
	}
	if !foundLease || gotLease != 7200 {
		t.Errorf("lease: found=%v got=%v want=7200", foundLease, gotLease)
	}
	if gotRenew != 3600 {
		t.Errorf("renew T1: got %d want 3600", gotRenew)
	}
	if gotRebind != 6300 {
		t.Errorf("rebind T2: got %d want 6300", gotRebind)
	}
}

// TestServerEncapsulateNoPending verifies Encapsulate returns 0 bytes
// when there are no pending responses.
func TestServerEncapsulateNoPending(t *testing.T) {
	var sv Server
	sv.Configure(testServerConfig([4]byte{192, 168, 1, 1}))

	var buf [512]byte
	n, err := sv.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("expected 0 bytes from empty server, got %d", n)
	}
}

// TestServerConfigValidation verifies that Configure rejects invalid configurations.
func TestServerConfigValidation(t *testing.T) {
	svAddr := [4]byte{192, 168, 1, 1}
	tests := []struct {
		name    string
		svAddr  [4]byte
		lease   LeaseConfig
		wantErr bool
	}{
		{name: "valid", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}},
		{name: "one client", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 31, LeaseSeconds: 3600}},
		{name: "no subnet", svAddr: svAddr, lease: LeaseConfig{LeaseSeconds: 3600}, wantErr: true},
		{name: "no address to lease", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 32, LeaseSeconds: 3600}, wantErr: true},
		{name: "server address is subnet broadcast", svAddr: [4]byte{192, 168, 1, 255}, lease: LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}, wantErr: true},
		{name: "loopback server address", svAddr: [4]byte{127, 0, 0, 5}, lease: LeaseConfig{SubnetBits: 24, LeaseSeconds: 3600}, wantErr: true}, // Its offers would be dropped by Client.
		{name: "router outside subnet", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 24, Router: [4]byte{10, 0, 0, 1}, LeaseSeconds: 3600}, wantErr: true},
		{name: "zero lease time", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 24}, wantErr: true},
		{name: "too many DNS servers", svAddr: svAddr, lease: LeaseConfig{SubnetBits: 24, DNS: make([][4]byte, 5), LeaseSeconds: 3600}, wantErr: true},
	}
	for _, tc := range tests {
		var sv Server
		err := sv.Configure(ServerConfig{ServerAddr: tc.svAddr, LeaseConfig: tc.lease})
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: got error %v, want error=%v", tc.name, err, tc.wantErr)
		}
	}
}

// The lease a server grants is that of its LeaseConfig, see [LeaseConfig.Lease]. Addresses it advertises are never leased.
func TestServer_LeaseConfig(t *testing.T) {
	// /29 has 6 hosts: server, router, DNS and NTP servers take 4 of them.
	svAddr := [4]byte{192, 0, 2, 1}
	router, dns1, ntp1 := [4]byte{192, 0, 2, 2}, [4]byte{192, 0, 2, 3}, [4]byte{192, 0, 2, 4}
	dns2, ntp2 := [4]byte{8, 8, 8, 8}, [4]byte{9, 9, 9, 9}
	cfg := ServerConfig{ServerAddr: svAddr, LeaseConfig: LeaseConfig{
		SubnetBits: 29, Router: router,
		DNS: [][4]byte{dns1, dns2}, NTP: [][4]byte{ntp1, ntp2},
		LeaseSeconds: 7200, RenewalSeconds: 1000, RebindingSeconds: 5000,
	}}
	st := serverTester{t: t}
	if err := st.sv.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	var leased [][4]byte
	for i := range byte(3) {
		mac := testMAC // Each a new client.
		mac[5] = i
		st.cl.BeginRequest(testXID+uint32(i), RequestConfig{ClientHardwareAddr: mac})
		err := st.request(nil)
		if _, ok := st.reply(); !ok || err != nil {
			if len(leased) != 2 {
				t.Fatalf("no offer after leasing %v: %v", leased, err)
			}
			return // Pool exhausted: .5 and .6 leased.
		} else if err := st.cl.Demux(st.buf[14:], testDHCPOff); err != nil {
			t.Fatal(err)
		}
		st.exchange(nil)
		var l Lease
		if !st.cl.Lease(&l) {
			t.Fatalf("no lease: state %s", st.cl.State())
		}
		got := viewLease(&l)
		a := got.addr.Addr()
		want := leaseView{addr: ipv4.PrefixFrom(a, 29), server: svAddr, hasServer: true, router: router, hasRouter: true,
			t1: 1000, t2: 5000, lease: 7200}
		if got != want || !sameServers(&l, [][4]byte{dns1, dns2}, [][4]byte{ntp1, ntp2}) {
			t.Fatalf("got\n%+v DNS %v NTP %v, want\n%+v", got, l.AppendDNSServers(nil), l.AppendNTPServers(nil), want)
		}
		if a == svAddr || a == router || a == dns1 || a == ntp1 || slices.Contains(leased, a) {
			t.Fatalf("leased %v, advertised or already leased in %v", a, leased)
		}
		leased = append(leased, a)
	}
	t.Fatalf("pool of 2 addresses leased %v", leased)
}

// TestServerRediscover verifies that a client that was previously bound
// can send a fresh DISCOVER and get re-served.
func TestServerRediscover(t *testing.T) {
	svAddr := [4]byte{192, 168, 1, 1}
	var sv Server
	sv.Configure(testServerConfig(svAddr))

	// First DORA cycle.
	var cl Client
	cl.BeginRequest(1, RequestConfig{
		ClientHardwareAddr: [6]byte{1, 2, 3, 4, 5, 6},
		ClientID:           []byte("rediscover-client"),
	})
	var buf [1024]byte
	n, _ := cl.Encapsulate(buf[:], -1, 0)
	sv.Demux(buf[:n], 0)
	n, _ = sv.Encapsulate(buf[:], -1, 0)
	cl.Demux(buf[:n], 0)
	n, _ = cl.Encapsulate(buf[:], -1, 0)
	sv.Demux(buf[:n], 0)
	n, _ = sv.Encapsulate(buf[:], -1, 0)
	cl.Demux(buf[:n], 0)
	if cl.State() != StateBound {
		t.Fatalf("first DORA: want StateBound, got %s", cl.State())
	}

	// Client reboots and sends fresh DISCOVER.
	cl.Abort()
	cl.BeginRequest(2, RequestConfig{
		ClientHardwareAddr: [6]byte{1, 2, 3, 4, 5, 6},
		ClientID:           []byte("rediscover-client"),
	})
	n, _ = cl.Encapsulate(buf[:], -1, 0)
	err := sv.Demux(buf[:n], 0)
	if err != nil {
		t.Fatalf("rediscover demux: %v", err)
	}
	n, _ = sv.Encapsulate(buf[:], -1, 0)
	if n == 0 {
		t.Fatal("no offer after rediscover")
	}
	err = cl.Demux(buf[:n], 0)
	if err != nil {
		t.Fatalf("rediscover offer demux: %v", err)
	}
	// Complete the second DORA.
	n, _ = cl.Encapsulate(buf[:], -1, 0)
	sv.Demux(buf[:n], 0)
	n, _ = sv.Encapsulate(buf[:], -1, 0)
	cl.Demux(buf[:n], 0)
	if cl.State() != StateBound {
		t.Errorf("second DORA: want StateBound, got %s", cl.State())
	}
}
