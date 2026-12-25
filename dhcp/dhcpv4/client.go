package dhcpv4

import (
	"encoding/binary"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/ipv4"
)

const (
	maxHostname   = 36 // [bytes]
	maxClientID   = 32 // [bytes]
	maxDNSServers = 4  // Excess servers in lease are ignored.
	maxNTPServers = 3
)

// Timing of [LeaseNext] and [RequestNext].
const (
	// Shortest wait before repeating a request to extend the lease. RFC 2131 section 4.4.5.
	minExtendWait = 60 * time.Second
	// First wait before sending a message again, doubled each time. RFC 2131 section 4.1 suggests 4 seconds:
	// shorter so that a lost message is recovered from within timeouts of a few seconds.
	minResendWait = 1 * time.Second
	maxResendWait = 64 * time.Second // RFC 2131 section 4.1.
	// How long an exchange may take before giving up on a silent server. RFC 2131 section 3.1 suggests about 60 seconds.
	maxRequestTime = 64 * time.Second
	// First wait before checking for an answer, doubled each time. Not in RFC 2131.
	minAnswerPoll = 1 * time.Second
)

// Client obtains and extends a single DHCPv4 lease. Exchanges with the server are started
// with the Begin* methods and followed with [Client.Peek]. Client keeps no time: calling
// BeginRenew and BeginRebind before lease expiry and Retransmit on timeout is up to the user. See [LeaseNext] and [RequestNext].
//
// ConnectionID changes when an exchange starts and when it ends, so Client must be
// registered on the stack after every Begin* call and needs no registration while bound.
// Client is not safe for concurrent use.
type Client struct {
	connID      atomic.Uint32
	reqHostname string
	lease       leaseParams

	currentXID  uint32
	state       ClientState
	svIPtos     ipv4.ToS
	resend      bool // Message sent from the current state is pending: set by Retransmit and on starting to renew or rebind.
	reqBcast    bool // RequestConfig.Broadcast, or set by Retransmit.
	clientIDLen uint8
	clientID    [maxClientID]byte
	clientMAC   [6]byte
	offer       addr4 // Offered address, leased address once State().HasIP().
	svip        addr4 // OptServerIdentification.
	reqIP       addr4 // RequestConfig.RequestedAddr.

	rx rxOptions // Scratch for received message.
}

// leaseParams are the parameters granted by the last ACK.
type leaseParams struct {
	tRenew    uint32
	tRebind   uint32
	tIPLease  uint32
	router    addr4
	subnet    addr4
	broadcast addr4
	gateway   addr4
	// TODO(soypat): make max dynamic?
	dns        [maxDNSServers][4]byte
	ntps       [maxNTPServers][4]byte
	ndns, nntp uint8
}

// parse is a [Frame.ForEachOption] callback. A method since closures allocate on TinyGo.
func (lease *leaseParams) parse(_ int, opt OptNum, data []byte) error {
	switch opt {
	case OptRenewTimeValue:
		lease.tRenew = maybeU32(data)
	case OptIPAddressLeaseTime:
		lease.tIPLease = maybeU32(data)
	case OptRebindingTimeValue:
		lease.tRebind = maybeU32(data)
	case OptRouter:
		lease.router.setmaybe(data[:min(4, len(data))]) // First is preferred.
	case OptBroadcastAddress:
		lease.broadcast.setmaybe(data)
	case OptSubnetMask:
		lease.subnet.setmaybe(data)
	case OptDNSServers:
		lease.ndns = setAddrs(lease.dns[:], data)
	case OptNTPServersAddresses:
		lease.nntp = setAddrs(lease.ntps[:], data)
	}
	return nil
}

// rxOptions identify a received message.
type rxOptions struct {
	msgType MessageType
	svip    addr4
}

// parse is a [Frame.ForEachOption] callback.
func (rx *rxOptions) parse(_ int, opt OptNum, data []byte) error {
	if opt == OptMessageType && len(data) == 1 {
		rx.msgType = MessageType(data[0])
	} else if opt == OptServerIdentification {
		rx.svip.setmaybe(data)
	}
	return nil
}

// addr4 is an IPv4 address which may not be present.
type addr4 struct {
	addr  [4]byte
	valid bool
}

func (a *addr4) unpack() ([4]byte, bool) {
	return a.addr, a.valid
}

func (a *addr4) setmaybe(data []byte) {
	if len(data) == 4 {
		a.set4([4]byte(data[:]))
	} else {
		a.valid = false
	}
}

func (a *addr4) set4(addr [4]byte) {
	a.valid = true
	a.addr = addr
}

// RequestConfig configures a request for a new lease. See [Client.BeginRequest].
type RequestConfig struct {
	// RequestedAddr is suggested to the server. Zero omits it.
	RequestedAddr [4]byte
	// ClientHardwareAddr is kept for the duration of the lease. Replies to other addresses are dropped.
	ClientHardwareAddr [6]byte
	// Optional hostname to request.
	Hostname string
	// ClientID identifies the client to the server throughout the lease. Contents are copied.
	// Empty uses the hardware type and ClientHardwareAddr, see RFC 2132 section 9.14.
	ClientID []byte
	// Broadcast asks server to broadcast replies until lease is obtained. Set if the stack
	// cannot receive packets addressed to the offered address. [Client.Retransmit] sets it
	// for the rest of the exchange.
	Broadcast bool
}

// Abort clears all DHCP state and disconnects from Stack (increments ConnectionID).
// The lease is dropped without notifying the server.
func (c *Client) Abort() {
	c.reset(0)
}

// BeginRequest starts an exchange identified by xid to obtain a new lease. Drops the
// current lease and any ongoing exchange. Returns [lneto.ErrInvalidConfig] with no effect
// for a zero xid, a hostname over 36 bytes or a client ID over 32 bytes.
func (c *Client) BeginRequest(xid uint32, cfg RequestConfig) error {
	if xid == 0 || len(cfg.Hostname) > maxHostname || len(cfg.ClientID) > maxClientID {
		return lneto.ErrInvalidConfig
	}
	c.reset(xid)
	c.state = StateInit
	c.reqHostname = cfg.Hostname
	c.reqBcast = cfg.Broadcast
	c.reqIP = addr4{addr: cfg.RequestedAddr, valid: !internal.IsZeroed(cfg.RequestedAddr[:]...)} // TODO(pato): what's lighter? Comparing the [4]byte or ...byte
	c.clientMAC = cfg.ClientHardwareAddr
	if len(cfg.ClientID) > 0 {
		c.clientIDLen = uint8(copy(c.clientID[:], cfg.ClientID))
	} else {
		c.clientID[0] = 1 // Ethernet hardware type.
		c.clientIDLen = 1 + uint8(copy(c.clientID[1:], c.clientMAC[:]))
	}
	return nil
}

// BeginRenew starts an exchange identified by xid to extend the lease with the server that
// granted it. Call again to retry. Returns [lneto.ErrBadState] without a lease or if rebinding.
func (c *Client) BeginRenew(xid uint32) error {
	return c.beginExtend(xid, StateRenewing)
}

// BeginRebind starts an exchange identified by xid to extend the lease with any server.
// Call again to retry. Returns [lneto.ErrBadState] without a lease.
func (c *Client) BeginRebind(xid uint32) error {
	return c.beginExtend(xid, StateRebinding)
}

// beginExtend starts an exchange to extend the lease. No effect on error.
func (c *Client) beginExtend(xid uint32, state ClientState) error {
	if xid == 0 {
		return lneto.ErrInvalidConfig
	} else if !c.state.HasIP() || c.state > state {
		return lneto.ErrBadState
	}
	c.connID.Add(1)
	c.currentXID = xid
	c.state = state
	c.resend = true
	return nil
}

// Peek returns the state of the exchange identified by xid: [StateBound] on success and
// [StateClosed] if the server refused it. ok is false if aborted or superseded by another exchange.
func (c *Client) Peek(xid uint32) (state ClientState, ok bool) {
	if xid == 0 || xid != c.currentXID {
		return StateClosed, false
	}
	return c.state, true
}

// Retransmit makes the unanswered DISCOVER or REQUEST of exchange xid pending again. No effect if there is none or while
// renewing or rebinding. ok is false if aborted or superseded by another exchange. The resent message and the rest of
// the exchange ask for broadcast replies: a server that resolves the offered address before replying gets no answer.
func (c *Client) Retransmit(xid uint32) (ok bool) {
	state, ok := c.Peek(xid)
	if ok && (state == StateSelecting && !c.offer.valid || state == StateRequesting) {
		c.resend = true
		c.reqBcast = true // Server may be unable to resolve the offered address: not answered until assigned.
	}
	return ok
}

// Protocol returns the UDP protocol number. Implements [lneto.StackNode].
func (c *Client) Protocol() uint64 { return uint64(lneto.IPProtoUDP) }

// LocalPort returns [DefaultClientPort]. Implements [lneto.StackNode].
func (c *Client) LocalPort() uint16 { return DefaultClientPort }

// ConnectionID changes on starting an exchange, on receiving the ACK or NAK that ends it and on abort. Implements [lneto.StackNode].
func (c *Client) ConnectionID() *atomic.Uint32 { return &c.connID }

// setIP sets the addressing of the IP header for a message sent in the current state.
func (c *Client) setIP(carrierFrame []byte, offsetToIP int) {
	if offsetToIP < 0 {
		return // No IP layer present.
	}
	ifrm, _ := ipv4.NewFrame(carrierFrame[offsetToIP:])
	ifrm.SetID((uint16(c.currentXID) ^ uint16(c.currentXID>>16)) + uint16(c.state))
	if c.state > StateInit {
		// Match server ToS since some routers drop DHCP requests if no ToS set apparently?
		ifrm.SetToS(c.svIPtos)
	}
	if !c.state.HasIP() {
		*ifrm.SourceAddr() = [4]byte{}
	}
	if c.state == StateRenewing {
		*ifrm.DestinationAddr() = c.svip.addr
	} else {
		*ifrm.DestinationAddr() = ipv4.BroadcastAddr()
	}
}

// Encapsulate writes the pending message of the ongoing exchange, if any. Messages are sent
// once unless [Client.Retransmit] is called. Sets IP addresses if offsetToIP is not negative.
// Returns [net.ErrClosed] if there is neither exchange nor lease.
func (c *Client) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	state := c.state // State to send from. c.state itself changes only once the message is written.
	switch {
	case state == StateInit || state == StateSelecting && c.offer.valid:
		// Not sent yet.
	case state == StateBound:
		return 0, nil // Done!
	case state == StateSelecting && !c.resend:
		return 0, nil // No offer received yet.
	case !c.resend:
		return 0, nil // Currently awaiting ACK.

	// Resend block.
	case state == StateSelecting:
		state = StateInit // RESEND discover.
	case state == StateRequesting:
		state = StateSelecting // RESENT request.
	}
	dst := carrierData[offsetToFrame:]
	frm, err := NewFrame(dst)
	if err != nil {
		return 0, err
	}
	opts := frm.OptionsPayload()
	if len(opts) < 255 {
		return 0, lneto.ErrShortBuffer
	}

	// Renewing and rebinding also send out request. They keep their state until reply.
	msgType, nextState := MsgRequest, state
	switch state {
	case StateInit:
		// Send out discover.
		msgType, nextState = MsgDiscover, StateSelecting
	case StateSelecting:
		// Send out request, we know we've received an offer by now.
		nextState = StateRequesting
	}

	// Options below always fit in 255 bytes.
	numOpts, _ := EncodeOption(opts, OptMessageType, byte(msgType))
	n, _ := EncodeOption(opts[numOpts:], OptParameterRequestList, defaultParamReqList[:]...)
	numOpts += n
	n, _ = EncodeOption16(opts[numOpts:], OptMaximumMessageSize, uint16(min(len(dst), math.MaxUint16)))
	numOpts += n
	switch state {
	case StateInit:
		if c.reqIP.valid {
			n, _ = EncodeOption(opts[numOpts:], OptRequestedIPaddress, c.reqIP.addr[:]...)
			numOpts += n
		}
	case StateSelecting:
		n, _ = EncodeOption(opts[numOpts:], OptRequestedIPaddress, c.offer.addr[:]...)
		numOpts += n
		n, _ = EncodeOption(opts[numOpts:], OptServerIdentification, c.svip.addr[:]...)
		numOpts += n
	}
	n, _ = EncodeOption(opts[numOpts:], OptClientIdentifier, c.clientID[:c.clientIDLen]...)
	numOpts += n
	if len(c.reqHostname) > 0 {
		n, _ = EncodeOptionString(opts[numOpts:], OptHostName, c.reqHostname)
		numOpts += n
	}
	opts[numOpts] = byte(OptEnd)
	numOpts++

	c.setHeader(frm)
	c.setIP(carrierData, offsetToIP)
	c.state = nextState
	c.resend = false
	return OptionsOffset + numOpts, nil
}

// Demux receives server replies. Returns [lneto.ErrPacketDrop] for messages of no use to the ongoing exchange.
func (c *Client) Demux(carrierData []byte, frameOffset int) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	frm, err := NewFrame(carrierData[frameOffset:])
	if err != nil {
		return err
	} else if frm.XID() != c.currentXID || frm.Op() != OpReply || *frm.CHAddrAs6() != c.clientMAC {
		return lneto.ErrPacketDrop // Reply to other client or to past exchange.
	} else if frm.MagicCookie() != MagicCookie {
		return lneto.ErrInvalidField
	}
	err = frm.ForEachOption(nil)
	if err != nil {
		return err
	}

	msgType := c.getMessageType(frm)
	server := c.rx.svip
	fromServer := server == c.svip
	awaitingServer := c.state == StateRequesting || c.state == StateRenewing
	yiaddr := *frm.YIAddr()
	// Of a host other than the server: not of this network, loopback, multicast, reserved or broadcast. RFC 1122 section 3.2.1.3.
	hasAddr := yiaddr[0] != 0 && yiaddr[0] != 127 && yiaddr[0] < 224 && yiaddr != server.addr && yiaddr != c.svip.addr
	switch {
	case msgType == MsgOffer && c.state == StateSelecting && !c.offer.valid && server.valid && hasAddr:
		// Lock in on this offer.
		c.offer.set4(*frm.YIAddr())
		c.svip = server

	case msgType == MsgAck && hasAddr && (c.state == StateRebinding || awaitingServer && (fromServer || !server.valid)):
		if server.valid {
			c.svip = server
		}
		c.setLease(frm)
		c.state = StateBound
		c.connID.Add(1)

	case msgType == MsgNack && (c.state == StateRebinding || awaitingServer && fromServer):
		c.reset(c.currentXID)
		return nil

	default:
		return lneto.ErrPacketDrop
	}
	c.resend = false // Answered.
	if frameOffset >= 28 && c.svIPtos == 0 {
		ifrm, _ := ipv4.NewFrame(carrierData)
		c.svIPtos = ifrm.ToS()
	}
	return nil
}

// getMessageType returns the message type of frm, zero if none. Sets c.rx.
func (c *Client) getMessageType(frm Frame) MessageType {
	c.rx = rxOptions{}
	frm.ForEachOption(c.rx.parse)
	return c.rx.msgType
}

// setLease replaces assigned address and lease parameters with those of the ACK frm.
func (c *Client) setLease(frm Frame) {
	c.offer.set4(*frm.YIAddr())
	c.lease = leaseParams{}
	if giaddr := *frm.GIAddr(); giaddr != [4]byte{} {
		c.lease.gateway.set4(giaddr) // Zero without relay agent.
	}
	frm.ForEachOption(c.lease.parse)
}

// setAddrs sets dst to the addresses in data and returns how many were set. Those that do not fit are ignored.
func setAddrs(dst [][4]byte, data []byte) (n uint8) {
	if len(data)%4 != 0 {
		return 0
	}
	for i := 0; i < len(dst) && 4*i < len(data); i++ {
		dst[i] = [4]byte(data[4*i:])
		n++
	}
	return n
}

func (c *Client) isClosed() bool { return c.state == StateClosed }

// setHeader writes the fixed part of a message sent in the current state.
func (c *Client) setHeader(frm Frame) {
	frm.ClearHeader()
	frm.SetOp(OpRequest)
	frm.SetXID(c.currentXID)
	frm.SetHardware(1, 6, 0)
	frm.SetSecs(1)
	if c.state.HasIP() {
		*frm.CIAddr() = c.offer.addr // Server replies to this address.
	} else if c.reqBcast {
		frm.SetFlags(FlagBroadcast)
	}
	copy(frm.CHAddrAs6()[:], c.clientMAC[:])
	frm.SetMagicCookie(MagicCookie)
}

// reset drops everything but the connection ID, which is incremented to end the stack registration.
func (c *Client) reset(xid uint32) {
	connID := c.connID.Load()
	*c = Client{currentXID: xid}
	c.connID.Store(connID + 1)
}

// State returns the state of the current exchange and lease. See [Client.Peek] to follow a given exchange.
func (d *Client) State() ClientState { return d.state }

// XID returns the identifier of the ongoing or last exchange, zero if there was none or it was aborted. See [Client.Peek].
func (d *Client) XID() uint32 { return d.currentXID }

// BroadcastAddr returns the broadcast address of the subnet. Returns false if omitted by server.
func (d *Client) BroadcastAddr() ([4]byte, bool) { return d.lease.broadcast.unpack() }

// AssignedAddr returns the leased address, or the offered address if [Client.State] is yet to have an IP.
func (d *Client) AssignedAddr() ([4]byte, bool) { return d.offer.unpack() }

// ServerAddr returns the identifier of the server whose offer was chosen or which last granted the lease.
func (d *Client) ServerAddr() ([4]byte, bool) { return d.svip.unpack() }

// RouterAddr returns the preferred router of the subnet. Returns false if omitted by server.
func (d *Client) RouterAddr() ([4]byte, bool) { return d.lease.router.unpack() }

// GatewayAddr returns the [Frame.GIAddr] field sent with the lease. Returns false if zero. See [Client.RouterAddr] for the default route.
func (d *Client) GatewayAddr() ([4]byte, bool) { return d.lease.gateway.unpack() }

// Subnet returns the subnet mask. Returns false if omitted by server.
func (d *Client) Subnet() ([4]byte, bool) { return d.lease.subnet.unpack() }

// RebindingSeconds returns time from request to start rebinding as sent by server, zero if omitted. See [LeaseTimes].
func (d *Client) RebindingSeconds() uint32 { return d.lease.tRebind }

// RenewalSeconds returns time from request to start renewing as sent by server, zero if omitted. See [LeaseTimes].
func (d *Client) RenewalSeconds() uint32 { return d.lease.tRenew }

// IPLeaseSeconds returns time from request to lease expiry. The maximum uint32 value means it never expires.
func (d *Client) IPLeaseSeconds() uint32 { return d.lease.tIPLease }

// LeaseTimes returns usable renewal (T1) and rebinding (T2) times of a lease from the values sent by a server,
// all in seconds, such that renew <= rebind <= lease. Zero and out of order values are replaced with
// the defaults of RFC 2131 section 4.4.5: lease/2 and lease*7/8.
func LeaseTimes(t1, t2, lease uint32) (renew, rebind uint32) {
	if t2 == 0 || t2 > lease {
		t2 = lease - lease/8 // lease*7 may overflow.
	}
	if t1 == 0 || t1 > t2 {
		t1 = min(max(lease/2, 1), t2) // Zero would have a 1 second lease renewed without pause.
	}
	return t1, t2
}

// LeaseNext returns the next step to keep the lease of a client in state and how long to wait before it, zero if due.
// Call again after waiting since the step may change. elapsed counts from the request for the lease and sinceRequest from
// the last one to extend it, not used if there is none: [StateBound]. t1, t2 and lease are in seconds, as sent by a server
// or from [LeaseTimes].
//
// Unanswered requests are repeated after half the time left to T2 or expiry, at least a minute, see RFC 2131 section 4.4.5.
// Meanwhile waits are of 1, 2, 4... seconds since the state changes when answered.
func LeaseNext(state ClientState, t1, t2, lease uint32, elapsed, sinceRequest time.Duration) (step LeaseStep, wait time.Duration) {
	const infinite = 0xffff_ffff // RFC 2131 section 3.3.
	if !state.HasIP() {
		return LeaseRestart, 0
	} else if lease == 0 || lease == infinite {
		return LeaseKeep, 0
	}
	t1, t2 = LeaseTimes(t1, t2, lease)
	renew, rebind, end := time.Duration(t1)*time.Second, time.Duration(t2)*time.Second, time.Duration(lease)*time.Second
	if elapsed >= end {
		return LeaseRestart, 0
	}
	step = LeaseRenew
	if elapsed >= rebind || state == StateRebinding {
		step = LeaseRebind
	}
	if state == StateBound {
		return step, max(renew-elapsed, 0)
	}
	requested := elapsed - sinceRequest
	next := rebind // When the step after the one requested is due.
	if requested >= rebind {
		next = end
	}
	due := requested + min(max((next-requested)/2, minExtendWait), next-requested)
	if requested < renew {
		due = renew // Requested early.
	} else if requested >= rebind && state == StateRenewing {
		due = requested // Should have been a rebind.
	}
	return step, min(max(due-elapsed, 0), max(sinceRequest, minAnswerPoll))
}

// RequestNext is [LeaseNext] for a client without a lease. Returns [LeaseAwait] and how long to wait for a reply, zero if
// the last message is due to be sent again, see [Client.Retransmit]. Returns [LeaseRestart] if there is no exchange or
// the server stopped answering after its offer. elapsed counts from the first time the message of state was sent and
// sinceSent from the last, both the same if sent once.
//
// Messages are due 1 second after the last and double up to 64, randomized by up to 25% either way so clients that boot
// together do not send together. random must not change between messages: the exchange's xid may be used.
// Meanwhile waits are as those of LeaseNext since the state changes when answered.
func RequestNext(state ClientState, elapsed, sinceSent time.Duration, random uint32) (step LeaseStep, wait time.Duration) {
	if state == StateClosed {
		return LeaseRestart, 0
	}
	// Waits before the last message add up to that wait less minResendWait, give or take 25%.
	wait = minResendWait
	for wait < maxResendWait && elapsed-sinceSent+minResendWait > wait*3/2 {
		wait *= 2
	}
	wait += (wait/2)*time.Duration(random>>16)>>16 - wait/4
	wait = max(wait-sinceSent, 0)
	if wait == 0 && state == StateRequesting && elapsed >= maxRequestTime {
		return LeaseRestart, 0 // Only the server of the chosen offer can answer, see RFC 2131 section 3.1.
	}
	return LeaseAwait, min(wait, max(sinceSent, minAnswerPoll))
}

// AppendDNSServers appends lease DNS servers to dst.
func (d *Client) AppendDNSServers(dst []netip.Addr) []netip.Addr {
	return appendAddrs(dst, d.lease.dns[:d.lease.ndns])
}

// AppendNTPServers appends lease NTP servers to dst.
func (d *Client) AppendNTPServers(dst []netip.Addr) []netip.Addr {
	return appendAddrs(dst, d.lease.ntps[:d.lease.nntp])
}

func appendAddrs(dst []netip.Addr, addrs [][4]byte) []netip.Addr {
	for i := range addrs {
		dst = append(dst, netip.AddrFrom4(addrs[i]))
	}
	return dst
}

// NumDNSServers returns the number of servers appended by [Client.AppendDNSServers].
func (d *Client) NumDNSServers() int { return int(d.lease.ndns) }

// DNSServerFirst returns the preferred DNS server, invalid if there is none.
func (d *Client) DNSServerFirst() netip.Addr {
	if d.lease.ndns < 1 {
		return netip.Addr{}
	}
	return netip.AddrFrom4(d.lease.dns[0])
}

// SubnetPrefix returns the assigned address with the prefix length of its subnet. Zero value if there is no [Client.AssignedAddr]
// or if [Client.SubnetCIDRBits] is zero: a valid /0 would hold every host.
func (d *Client) SubnetPrefix() ipv4.Prefix {
	prefixLen := d.SubnetCIDRBits()
	if !d.offer.valid || prefixLen == 0 {
		return ipv4.Prefix{}
	}
	return ipv4.PrefixFrom(d.offer.addr, prefixLen)
}

// SubnetCIDRBits returns the prefix length of the subnet. Zero if omitted by server or if the bits set in [Client.Subnet] are not contiguous.
func (d *Client) SubnetCIDRBits() uint8 {
	if !d.lease.subnet.valid {
		return 0
	}
	hostMask := ^binary.BigEndian.Uint32(d.lease.subnet.addr[:])
	if hostMask&(hostMask+1) != 0 {
		return 0
	}
	return uint8(bits.LeadingZeros32(hostMask))
}

// defaultParamReqList are the options asked of the server in every message.
var defaultParamReqList = [...]byte{
	byte(OptSubnetMask),
	byte(OptTimeOffset),
	byte(OptRouter),
	byte(OptInterfaceMTUSize),
	byte(OptBroadcastAddress),
	byte(OptDNSServers),
	byte(OptDomainName),
	byte(OptNTPServersAddresses),
}

// maybeU32 returns zero for data of unexpected length.
func maybeU32(b []byte) uint32 {
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
