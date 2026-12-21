package dhcpv4

import (
	"encoding/binary"
	"io"
	"log/slog"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/ipv4"
)

type Client struct {
	connID      atomic.Uint32
	reqHostname string
	clientID    []byte
	hostname    []byte
	dns         []netip.Addr
	ntps        []netip.Addr

	svIPtos    ipv4.ToS
	tRenew     uint32
	tRebind    uint32
	tIPLease   uint32
	currentXID uint32
	state      ClientState
	clientMAC  [6]byte
	offer      addr4
	svip       addr4 // OptServerIdentification.
	reqIP      addr4
	router     addr4
	subnet     addr4
	broadcast  addr4
	gateway    addr4
	resend     bool

	auxbuf [64]byte
}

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

type RequestConfig struct {
	RequestedAddr      [4]byte
	ClientHardwareAddr [6]byte
	// Optional hostname to request.
	Hostname string
	ClientID string
}

// Reset clears all DHCP state and disconnects from Stack (increments ConnectionID).
func (c *Client) Reset() {
	c.reset(0)
}

func (c *Client) BeginRequest(xid uint32, cfg RequestConfig) error {
	if len(cfg.Hostname) > 36 {
		return lneto.ErrInvalidConfig
	} else if c.state != StateInit && c.state != 0 {
		return lneto.ErrInvalidConfig
	} else if xid == 0 {
		return lneto.ErrInvalidConfig
	} else if len(cfg.ClientID) > 32 {
		return lneto.ErrInvalidConfig
	}
	c.reset(xid)
	c.state = StateInit
	c.currentXID = xid
	c.reqHostname = cfg.Hostname
	c.reqIP = addr4{addr: cfg.RequestedAddr, valid: !internal.IsZeroed(cfg.RequestedAddr[:]...)} // TODO(pato): what's lighter? Comparing the [4]byte or ...byte
	c.clientMAC = cfg.ClientHardwareAddr
	if cfg.ClientID != "" {
		c.clientID = append(c.clientID[:0], cfg.ClientID...)
	} else {
		c.clientID = append(c.clientID[:0], c.clientMAC[:]...)
	}
	return nil
}

// Retransmit makes the next Encapsulate send the last DISCOVER or REQUEST
// again with the same transaction ID, for when no reply came. RFC 2131 section 4.1.
func (c *Client) Retransmit() {
	switch c.state {
	case StateSelecting, StateRequesting, StateRenewing, StateRebinding:
		c.resend = true
	}
}

// BeginRenew starts extending the lease of a bound client with a REQUEST
// unicast to the server that granted it. RFC 2131 section 4.4.5.
func (c *Client) BeginRenew(xid uint32) error {
	if c.state != StateBound || xid == 0 {
		return lneto.ErrInvalidConfig
	}
	c.currentXID = xid
	c.state = StateRenewing
	c.resend = true
	return nil
}

// BeginRebind starts extending the lease with a broadcast REQUEST to any
// server, after renewing got no reply. RFC 2131 section 4.4.5.
func (c *Client) BeginRebind(xid uint32) error {
	if (c.state != StateBound && c.state != StateRenewing) || xid == 0 {
		return lneto.ErrInvalidConfig
	}
	c.currentXID = xid
	c.state = StateRebinding
	c.resend = true
	return nil
}

// Expire drops the lease and closes the client, for when the lease ran out or
// the server refused to extend it.
func (c *Client) Expire() {
	c.reset(0)
	c.state = StateInit
}

func (c *Client) Protocol() uint64             { return uint64(lneto.IPProtoUDP) }
func (c *Client) LocalPort() uint16            { return DefaultClientPort }
func (c *Client) ConnectionID() *atomic.Uint32 { return &c.connID }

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
	src, dst := ifrm.SourceAddr(), ifrm.DestinationAddr()
	*src, *dst = [4]byte{}, [4]byte{255, 255, 255, 255}
	switch c.state {
	case StateRenewing:
		*src, *dst = c.offer.addr, c.svip.addr
	case StateRebinding:
		*src = c.offer.addr
	}
}

func (c *Client) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	send := c.state
	if c.resend && c.state == StateSelecting && !c.offer.valid {
		send = StateInit
	} else if c.resend && c.state == StateRequesting {
		send = StateSelecting
	}
	if c.state == StateRenewing || c.state == StateRebinding {
		if !c.resend {
			return 0, nil // Awaiting ACK.
		}
	}
	if c.isClosed() {
		return 0, net.ErrClosed
	} else if send == StateSelecting && !c.offer.valid {
		return 0, nil // No offer received yet.
	} else if send == StateBound {
		return 0, nil // Done!
	} else if send == StateRequesting {
		return 0, nil // Currently awaiting ACK.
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

	var nextState ClientState
	var numOpts int
	switch send {
	case StateInit:
		// Send out discover.
		n, _ := EncodeOption(opts[numOpts:], OptMessageType, byte(MsgDiscover))
		numOpts += n
		n, _ = EncodeOption(opts[numOpts:], OptParameterRequestList, defaultParamReqList...)
		numOpts += n
		maxlen := min(len(dst), math.MaxUint16)
		n, _ = EncodeOption16(opts[numOpts:], OptMaximumMessageSize, uint16(maxlen))
		numOpts += n
		if c.reqIP.valid {
			n, _ = EncodeOption(opts[numOpts:], OptRequestedIPaddress, c.reqIP.addr[:]...)
			numOpts += n
		}
		nextState = StateSelecting

	case StateSelecting:
		if !c.offer.valid {
			return 0, nil // Offer not yet received.
		}
		// Send out request, we know we've received an offer by now.
		n, _ := EncodeOption(opts[numOpts:], OptMessageType, byte(MsgRequest))
		numOpts += n
		n, _ = EncodeOption(opts[numOpts:], OptRequestedIPaddress, c.offer.addr[:]...)
		numOpts += n
		n, _ = EncodeOption(opts[numOpts:], OptServerIdentification, c.svip.addr[:]...)
		numOpts += n
		nextState = StateRequesting

	case StateRenewing, StateRebinding:
		// The address goes in ciaddr, without the requested address and
		// server identifier options. RFC 2131 section 4.3.2.
		n, _ := EncodeOption(opts[numOpts:], OptMessageType, byte(MsgRequest))
		numOpts += n
		n, _ = EncodeOption(opts[numOpts:], OptParameterRequestList, defaultParamReqList...)
		numOpts += n
		nextState = send

	default:
		internal.LogAttrs(nil, slog.LevelError, "dhcpv4:unhandled-state", slog.String("state", c.state.String()))
		return 0, lneto.ErrBug
	}
	n, _ := EncodeOption(opts[numOpts:], OptClientIdentifier, c.clientID...)
	numOpts += n
	if len(c.reqHostname) > 0 {
		n, err := EncodeOptionString(opts[numOpts:], OptHostName, c.reqHostname)
		numOpts += n
		if err != nil {
			return 0, err
		}
	}

	opts[numOpts] = byte(OptEnd)
	numOpts++
	c.setHeader(frm)
	c.setIP(carrierData, offsetToIP)
	c.state = nextState
	c.resend = false
	return OptionsOffset + numOpts, nil
}

func (c *Client) Demux(carrierData []byte, frameOffset int) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	pkt := carrierData[frameOffset:]
	frm, err := NewFrame(pkt)
	if err != nil {
		return err
	} else if frm.XID() != c.currentXID {
		return lneto.ErrMismatch
	} else if frm.MagicCookie() != MagicCookie {
		return lneto.ErrInvalidField
	}
	msgType := c.getMessageType(frm)
	if msgType == MsgNack {
		if c.state == StateRenewing || c.state == StateRebinding {
			c.Expire()
			return nil
		}
		return lneto.ErrPacketDrop
	}

	msgOK := msgType == MsgOffer || msgType == MsgAck
	if !msgOK {
		internal.LogAttrs(nil, slog.LevelError, "invalid DHCP message", slog.Uint64("type", uint64(msgType)))
		return lneto.ErrBug
	}
	err = c.setOptions(frm)
	if err != nil {
		return err
	}

	switch c.state {
	case StateSelecting:
		if msgType == MsgOffer && !c.offer.valid {
			// Lock in on this offer.
			c.gateway.set4(*frm.GIAddr())
			c.offer.set4(*frm.YIAddr())
		}

	case StateRequesting, StateRenewing, StateRebinding:
		if msgType == MsgAck {
			c.state = StateBound
		}
	default:
		internal.LogAttrs(nil, slog.LevelError, "dhcpv4:unexpected-recv-state", slog.String("state", c.state.String()))
		return lneto.ErrBug
	}
	if frameOffset > 28 && c.svIPtos == 0 {
		ifrm, _ := ipv4.NewFrame(carrierData)
		c.svIPtos = ifrm.ToS()
	}
	return nil
}

func (c *Client) getMessageType(frm Frame) MessageType {
	c.auxbuf[0] = 255
	ptrMsgType := &c.auxbuf[0]
	frm.ForEachOption(func(_ int, opt OptNum, data []byte) error {
		if opt == OptMessageType && len(data) == 1 {
			*ptrMsgType = data[0]
			return io.EOF
		}
		return nil
	})
	return MessageType(*ptrMsgType)
}

func (c *Client) setOptions(frm Frame) error {
	err := frm.ForEachOption(func(_ int, opt OptNum, data []byte) error {
		switch opt {
		case OptRenewTimeValue:
			c.tRenew = maybeU32(data)
		case OptIPAddressLeaseTime:
			c.tIPLease = maybeU32(data)
		case OptRebindingTimeValue:
			c.tRebind = maybeU32(data)
		case OptServerIdentification:
			c.svip.setmaybe(data)
		case OptRouter:
			c.router.setmaybe(data)
		case OptBroadcastAddress:
			c.broadcast.setmaybe(data)
		case OptSubnetMask:
			c.subnet.setmaybe(data)

		case OptHostName:
			if len(data) < maxHostSize {
				c.hostname = append(c.hostname[:0], data...)
			}
		case OptDNSServers:
			if len(c.dns) > 0 || len(data)%4 != 0 {
				return nil // No DNS parsing if already got in previous exchange.
			}
			for i := 0; i < len(data); i += 4 {
				c.dns = append(c.dns, netip.AddrFrom4([4]byte(data[i:i+4])))
			}
		case OptNTPServersAddresses:
			if len(c.ntps) > 0 || len(data)%4 != 0 {
				return nil
			}
			for i := 0; i < len(data); i += 4 {
				c.ntps = append(c.ntps, netip.AddrFrom4([4]byte(data[i:i+4])))
			}
		}
		return nil
	})
	return err
}

func (c *Client) isClosed() bool { return c.state == 0 || c.currentXID == 0 }

func (c *Client) setHeader(frm Frame) {
	frm.ClearHeader()
	frm.SetOp(OpRequest)
	frm.SetXID(c.currentXID)
	frm.SetHardware(1, 6, 0)
	frm.SetSecs(1)
	if c.state.HasIP() {
		*frm.CIAddr() = c.offer.addr
	} else {
		// The stack answers ARP only for its own address, so a server that
		// resolves the offered address before a unicast reply gets no answer.
		frm.SetFlags(FlagBroadcast)
	}
	copy(frm.CHAddrAs6()[:], c.clientMAC[:])
	frm.SetMagicCookie(MagicCookie)
}

func (c *Client) reset(xid uint32) {
	connID := c.connID.Load()
	*c = Client{
		reqHostname: c.reqHostname,
		currentXID:  xid,
		reqIP:       c.reqIP,
		clientMAC:   c.clientMAC,
		clientID:    c.clientID,
		dns:         c.dns[:0],
		ntps:        c.ntps[:0],
		hostname:    c.hostname[:0],
	}
	c.connID.Store(connID + 1)
}

func (d *Client) State() ClientState { return d.state }

func (d *Client) BroadcastAddr() ([4]byte, bool)                 { return d.broadcast.unpack() }
func (d *Client) AssignedAddr() ([4]byte, bool)                  { return d.offer.unpack() }
func (d *Client) ServerAddr() ([4]byte, bool)                    { return d.svip.unpack() }
func (d *Client) RouterAddr() ([4]byte, bool)                    { return d.router.unpack() }
func (d *Client) GatewayAddr() ([4]byte, bool)                   { return d.gateway.unpack() }
func (d *Client) Subnet() ([4]byte, bool)                        { return d.subnet.unpack() }
func (d *Client) RebindingSeconds() uint32                       { return d.tRebind }
func (d *Client) RenewalSeconds() uint32                         { return d.tRenew }
func (d *Client) IPLeaseSeconds() uint32                         { return d.tIPLease }
func (d *Client) AppendDNSServers(dst []netip.Addr) []netip.Addr { return append(dst, d.dns...) }
func (d *Client) NumDNSServers() int                             { return len(d.dns) }
func (d *Client) DNSServerFirst() netip.Addr {
	if len(d.dns) < 1 {
		return netip.Addr{}
	}
	return d.dns[0]
}

func (d *Client) SubnetPrefix() ipv4.Prefix {
	if !d.offer.valid {
		return ipv4.Prefix{}
	}
	return ipv4.PrefixFrom(d.offer.addr, d.SubnetCIDRBits())
}

func (d *Client) SubnetCIDRBits() uint8 {
	if !d.subnet.valid {
		return 0
	}
	v := binary.BigEndian.Uint32(d.subnet.addr[:])
	return 32 - uint8(bits.TrailingZeros32(v))
}

var defaultParamReqList = []byte{
	byte(OptSubnetMask),
	byte(OptTimeOffset),
	byte(OptRouter),
	byte(OptInterfaceMTUSize),
	byte(OptBroadcastAddress),
	byte(OptDNSServers),
	byte(OptDomainName),
	byte(OptNTPServersAddresses),
}

func maybeU32(b []byte) uint32 {
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
