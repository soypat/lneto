package dhcpv4

import (
	"encoding/binary"
	"errors"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/ipv4"
)

var (
	errOptionNotFit    = errors.New("DHCPv4: options dont fit")
	errPoolExhausted   = errors.New("dhcpv4 server: address pool exhausted")
	errUnknownClient   = errors.New("dhcpv4 server: request for non existing client")
	errUnexpectedXID   = errors.New("dhcpv4 server: unexpected XID for client")
	errUnexpectedState = errors.New("dhcpv4 server: request in unexpected state")
	errNotOffered      = errors.New("dhcpv4 server: request for address not offered")
	errUnhandledMsg    = errors.New("dhcpv4 server: unhandled message type")
)

// Server leases the IPv4 addresses of a subnet to DHCPv4 clients. Call [Server.Configure] before use.
// Server keeps no time: addresses are only freed when clients release them or choose the offer of another server.
// Server is not safe for concurrent use.
type Server struct {
	connID       atomic.Uint32
	nextAddr     [4]byte
	subnet       ipv4.Prefix
	hosts        map[[36]byte]serverEntry
	vld          lneto.Validator
	pending      int
	leaseSeconds uint32
	port         uint16
	siaddr       [4]byte
	gwaddr       [4]byte
	dns          [4]byte
}

// ServerConfig contains configuration parameters for [Server.Configure].
type ServerConfig struct {
	// ServerAddr is the DHCP server's own IPv4 address.
	ServerAddr [4]byte
	// Gateway advertised to clients as default router. Zero value omits the option.
	Gateway [4]byte
	// DNS server address advertised to clients. Zero value omits the option.
	DNS [4]byte
	// Subnet defines the network prefix for address allocation and subnet mask responses.
	Subnet ipv4.Prefix
	// LeaseSeconds is the lease duration. Zero defaults to 3600.
	LeaseSeconds uint32
	// Port is the server listening port. Zero defaults to DefaultServerPort.
	Port uint16
}

// serverEntry is the lease of a client and the state of its ongoing exchange.
type serverEntry struct {
	hostname    string
	xid         uint32
	port        uint16
	addr        [4]byte
	giaddr      [4]byte // Relay agent of last message, zero if none.
	requestlist [10]byte
	hwaddr      [6]byte
	clientIdlen uint8
	// Possible states:
	//  - 0: No entry/uninitialized
	//  - Init: Server received discover, pending Offer sent out.
	//  - Selecting: Server sent out offer, request not received.
	//  - Requesting: Request received, pending Ack sent out.
	//  - Bound: Ack sent out, no more pending data to be sent.
	// A request to extend the lease or retransmitted after a lost Ack takes Bound back to Requesting.
	state ClientState
	// Client asked for broadcast replies and has no address yet.
	broadcast bool
}

// Configure resets and configures the server with the given configuration.
// The connection ID is incremented on each call to invalidate existing connections.
// The hosts map is reused across calls to avoid reallocation.
func (sv *Server) Configure(cfg ServerConfig) error {
	if !cfg.Subnet.IsValid() {
		return errors.New("dhcpv4 server: invalid subnet")
	} else if !cfg.Subnet.Contains(cfg.ServerAddr) {
		return errors.New("dhcpv4 server: server address outside subnet")
	}
	port := cfg.Port
	if port == 0 {
		port = DefaultServerPort
	}
	lease := cfg.LeaseSeconds
	if lease == 0 {
		lease = 3600
	}
	hosts := sv.hosts
	if hosts == nil {
		hosts = make(map[[36]byte]serverEntry)
	} else {
		for k := range hosts {
			delete(hosts, k)
		}
	}
	connID := sv.connID.Load()
	*sv = Server{
		siaddr:       cfg.ServerAddr,
		gwaddr:       cfg.Gateway,
		dns:          cfg.DNS,
		subnet:       cfg.Subnet,
		port:         port,
		leaseSeconds: lease,
		nextAddr:     cfg.Subnet.Next(cfg.ServerAddr),
		hosts:        hosts,
	}
	sv.connID.Store(connID + 1)
	return nil
}

func (sv *Server) ConnectionID() *atomic.Uint32 { return &sv.connID }
func (sv *Server) Protocol() uint64             { return uint64(lneto.IPProtoUDP) }
func (sv *Server) LocalPort() uint16            { return sv.port }

// Demux receives a client message. The reply to it, if any, is left pending for [Server.Encapsulate].
func (sv *Server) Demux(carrierData []byte, frameOffset int) error {
	isIPLayer := frameOffset >= 28
	dhcpData := carrierData[frameOffset:]
	dfrm, err := NewFrame(dhcpData)
	if err != nil {
		return err
	} else if dfrm.Op() != OpRequest {
		return lneto.ErrPacketDrop // Reply of other server.
	} else if dfrm.MagicCookie() != MagicCookie {
		return lneto.ErrInvalidField
	}
	dfrm.ValidateSize(&sv.vld)
	if sv.vld.HasError() {
		return sv.vld.ErrPop()
	}

	var msgType MessageType
	var clientID []byte
	var reqlist []byte
	var reqAddr []byte
	var serverID []byte
	var hostname []byte
	err = dfrm.ForEachOption(func(off int, op OptNum, data []byte) error {
		switch op {
		case OptMessageType:
			if len(data) == 1 {
				msgType = MessageType(data[0])
			}
		case OptHostName:
			if len(data) <= 36 {
				hostname = data
			}
		case OptClientIdentifier:
			if len(data) <= 36 {
				clientID = data
			}
		case OptParameterRequestList:
			reqlist = data
		case OptRequestedIPaddress:
			if len(data) == 4 {
				reqAddr = data
			}
		case OptServerIdentification:
			if len(data) == 4 {
				serverID = data
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	ciaddr := *dfrm.CIAddr()
	var clientIDRaw [36]byte
	var client serverEntry
	var clientExists bool
	if len(clientID) == 0 {
		// No explicit client identifier: use chaddr as the stable lookup key.
		// This lets the server correlate Discover→Offer→Request even when
		// ciaddr=0.0.0.0 (client has no IP yet), which is the normal case
		// for first-time lease acquisition (RFC 2131 §4.3.1).
		chaddr := *dfrm.CHAddrAs6()
		copy(clientIDRaw[:], chaddr[:])
		client, clientExists = sv.getClient(clientIDRaw)
		if !clientExists {
			// Fallback: look up by ciaddr for clients that did send ciaddr.
			if ciaddr != ([4]byte{}) {
				client, clientIDRaw, clientExists = sv.getClientByIP(ciaddr)
			}
		}
	} else {
		copy(clientIDRaw[:], clientID)
		client, clientExists = sv.getClient(clientIDRaw)
	}

	client.broadcast = dfrm.Flags()&FlagBroadcast != 0 && ciaddr == [4]byte{}
	client.giaddr = *dfrm.GIAddr()
	switch msgType {
	case MsgDiscover:
		if clientExists && (client.state == StateInit || client.state == StateRequesting) {
			sv.pending-- // Cancel unfulfilled pending response.
		}
		if !clientExists {
			addr, ok := sv.allocAddr(reqAddr)
			if !ok {
				return errPoolExhausted
			}
			client.addr = addr
		}
		copy(client.requestlist[:], reqlist)
		client.state = StateInit
		client.hostname = string(hostname)
		client.xid = dfrm.XID()
		client.hwaddr = *dfrm.CHAddrAs6()
		if isIPLayer {
			_, client.port, _ = getSrcIPPort(carrierData)
		}
		client.clientIdlen = uint8(len(clientID))
		sv.pending++

	case MsgRequest:
		if !clientExists {
			return errUnknownClient
		}
		if len(serverID) != 0 && [4]byte(serverID) != sv.siaddr {
			// Client chose another server. Declines our offer if there is one, see RFC 2131 section 4.3.2.
			if dfrm.XID() != client.xid || client.state != StateInit && client.state != StateSelecting {
				return lneto.ErrPacketDrop
			}
			sv.removeClient(clientIDRaw, client)
			return nil
		}
		extendsLease := ciaddr == client.addr && (client.state == StateBound || client.state == StateRequesting)
		if extendsLease {
			client.xid = dfrm.XID() // Renewals and rebinds are exchanges of their own.
		} else if dfrm.XID() != client.xid {
			return errUnexpectedXID
		} else if client.state == StateInit {
			return errUnexpectedState // Offer not sent yet.
		} else if len(reqAddr) != 0 && [4]byte(reqAddr) != client.addr || ciaddr != [4]byte{} && ciaddr != client.addr {
			return errNotOffered
		}
		if client.state != StateRequesting {
			client.state = StateRequesting
			sv.pending++
		}

	case MsgRelease:
		if !clientExists {
			return errUnknownClient
		}
		sv.removeClient(clientIDRaw, client)
		return nil

	default:
		return errUnhandledMsg
	}
	sv.hosts[clientIDRaw] = client
	return nil
}

// Encapsulate writes the reply pending for one client, zero length if there are none.
// Sets IP and Ethernet destination if carrierData contains those layers.
func (sv *Server) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	carrierIsIP := offsetToIP >= 0
	dfrm, err := NewFrame(carrierData[offsetToFrame:])
	if err != nil {
		return 0, err
	}
	optBuf := dfrm.OptionsPayload()
	if len(optBuf) < 255 {
		return 0, errOptionNotFit
	}
	if sv.pending == 0 {
		return 0, nil // No pending outgoing frames.
	}

	var client serverEntry
	var clientID [36]byte
	for k, v := range sv.hosts {
		pending := v.state == StateInit || v.state == StateRequesting
		if pending {
			client = v
			clientID = k
			break
		}
	}
	if client.state == 0 {
		return 0, nil // Nothing to do.
	}
	futureState := ClientState(0)
	var nopt int
	switch client.state {
	case StateInit:
		futureState = StateSelecting
		nopt, err = EncodeOption(optBuf[nopt:], OptMessageType, byte(MsgOffer))
	case StateRequesting:
		futureState = StateBound
		nopt, err = EncodeOption(optBuf[nopt:], OptMessageType, byte(MsgAck))
	}
	if err != nil {
		return 0, err
	}
	n, _ := EncodeOption(optBuf[nopt:], OptServerIdentification, sv.siaddr[:]...)
	nopt += n
	if sv.gwaddr != [4]byte{} {
		n, _ = EncodeOption(optBuf[nopt:], OptRouter, sv.gwaddr[:]...)
		nopt += n
	}
	if sv.subnet.IsValid() {
		bits := uint(sv.subnet.Bits())
		mask := ^uint32(0) << (32 - bits)
		var maskBuf [4]byte
		binary.BigEndian.PutUint32(maskBuf[:], mask)
		n, _ = EncodeOption(optBuf[nopt:], OptSubnetMask, maskBuf[:]...)
		nopt += n
	}
	if sv.dns != [4]byte{} {
		n, _ = EncodeOption(optBuf[nopt:], OptDNSServers, sv.dns[:]...)
		nopt += n
	}
	if sv.leaseSeconds > 0 {
		renew, rebind := LeaseTimes(0, 0, sv.leaseSeconds)
		n, _ = EncodeOption32(optBuf[nopt:], OptIPAddressLeaseTime, sv.leaseSeconds)
		nopt += n
		n, _ = EncodeOption32(optBuf[nopt:], OptRenewTimeValue, renew)
		nopt += n
		n, _ = EncodeOption32(optBuf[nopt:], OptRebindingTimeValue, rebind)
		nopt += n
	}
	optBuf[nopt] = byte(OptEnd)
	nopt++

	dfrm.ClearHeader()
	dfrm.SetOp(OpReply)
	dfrm.SetHardware(1, 6, 0)
	dfrm.SetXID(client.xid)
	dfrm.SetSecs(0)
	ipDst, hwDst := client.addr, client.hwaddr
	if client.broadcast {
		dfrm.SetFlags(FlagBroadcast)
		ipDst, hwDst = ipv4.BroadcastAddr(), ethernet.BroadcastAddr()
	}
	*dfrm.YIAddr() = client.addr // Offer here.
	*dfrm.SIAddr() = sv.siaddr
	*dfrm.GIAddr() = client.giaddr
	copy(dfrm.CHAddrAs6()[:], client.hwaddr[:])
	dfrm.SetMagicCookie(MagicCookie)
	if carrierIsIP {
		err = internal.SetIPAddrs(carrierData[offsetToIP:], 0, sv.siaddr[:], ipDst[:])
		if err != nil {
			return 0, err
		}
		// Per RFC 2131 §4.1: unicast Offer/Ack to chaddr because the client
		// does not yet have the offered IP, so no ARP entry exists.
		// The Ethernet layer sets dst=gwmac before calling us; overwrite it
		// here so the frame reaches the client via its hardware address.
		// offsetToIP==14 means the Ethernet header is at carrierData[0:14].
		// Clients which asked for broadcast replies are sent to the broadcast address instead.
		if offsetToIP >= 14 {
			copy(carrierData[offsetToIP-14:offsetToIP-8], hwDst[:])
		}
	}

	client.state = futureState

	// Set server state.
	sv.hosts[clientID] = client
	sv.pending--
	return OptionsOffset + nopt, nil
}

// allocAddr allocates the next available address from the pool.
// If reqAddr is a usable 4-byte address it is preferred. Returns false if the pool is exhausted.
func (sv *Server) allocAddr(reqAddr []byte) ([4]byte, bool) {
	if len(reqAddr) == 4 && sv.isAddrUsable([4]byte(reqAddr)) {
		return [4]byte(reqAddr), true
	}
	// At most len(hosts)+5 addresses are unusable (leases, network, broadcast,
	// server, gateway, DNS), so if any address is free the cursor reaches it
	// within that many steps. Wrapping past the subnet end is harmless.
	for range len(sv.hosts) + 6 {
		a := sv.nextAddr
		sv.nextAddr = sv.subnet.Next(a)
		if sv.isAddrUsable(a) {
			return a, true
		}
	}
	return [4]byte{}, false
}

// isAddrUsable reports whether addr may be leased: inside the subnet, not the
// network or broadcast address, not an address the server advertises and not already leased.
func (sv *Server) isAddrUsable(addr [4]byte) bool {
	if !sv.subnet.Contains(addr) || addr == sv.siaddr || addr == sv.gwaddr || addr == sv.dns {
		return false
	}
	hostMask := ^uint32(0) >> sv.subnet.Bits()
	host := binary.BigEndian.Uint32(addr[:]) & hostMask
	return host != 0 && host != hostMask && !sv.isAddrAssigned(addr)
}

func (sv *Server) isAddrAssigned(addr [4]byte) bool {
	for _, v := range sv.hosts {
		if v.addr == addr {
			return true
		}
	}
	return false
}

// removeClient frees the address of client and cancels the reply pending for it, if any.
func (sv *Server) removeClient(clientID [36]byte, client serverEntry) {
	if client.state == StateInit || client.state == StateRequesting {
		sv.pending--
	}
	delete(sv.hosts, clientID)
}

func (sv *Server) getClient(clientID [36]byte) (serverEntry, bool) {
	entry, ok := sv.hosts[clientID]
	return entry, ok
}

func (sv *Server) getClientByIP(ip [4]byte) (serverEntry, [36]byte, bool) {
	for k, v := range sv.hosts {
		if v.addr == ip {
			return v, k, true
		}
	}
	return serverEntry{}, [36]byte{}, false
}

func getSrcIPPort(ipCarrier []byte) (srcaddr []byte, port uint16, err error) {
	srcaddr, _, _, off, err := internal.GetIPAddr(ipCarrier)
	if err != nil {
		return srcaddr, port, err
	} else if len(ipCarrier[off:]) < 2 {
		return srcaddr, port, errors.New("getSrcIPPort got only IP layer")
	}
	port = binary.BigEndian.Uint16(ipCarrier[off:]) // TCP and UDP share same port offsets.
	return srcaddr, port, nil
}
