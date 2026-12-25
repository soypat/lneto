package dhcpv4

import (
	"errors"
	"unsafe"

	"github.com/soypat/lneto"
)

//go:generate stringer -type=OptNum,Op,MessageType,ClientState,LeaseStep -linecomment -output stringers.go

// ErrNAK signals the server refused or revoked the lease. A new lease must be requested.
// Not returned by [Client], which enters [StateClosed] instead. For use by callers of [Client.Peek].
var ErrNAK = errors.New("dhcpv4: server sent NAK")

// errUnusableLease is returned by [Client.Demux] for an OFFER or ACK of the ongoing exchange whose address
// or subnet mask is missing or unusable, so a misbehaving server is told apart from unrelated traffic.
var errUnusableLease = errors.New("dhcpv4: reply holds no usable address or subnet mask")

// ClientState transition table during request:
//
//	StateInit      -> | Send out Discover  | -> StateSelecting
//	StateSelecting -> |Accept Offer+Request| -> StateRequesting
//	StateRequesting-> |    Receive Ack     | -> StateBound
//	StateBound     -> | BeginRenew+Request | -> StateRenewing  -> | Receive Ack | -> StateBound
//	StateRenewing  -> | BeginRebind+Request| -> StateRebinding -> | Receive Ack | -> StateBound
//
// Receiving a Nack while requesting, renewing or rebinding leads to StateClosed.
type ClientState uint8

const (
	// No exchange and no lease: before first request, after abort or NAK.
	StateClosed ClientState = iota // closed
	// On beginning a request after clean slate boot, abort, NAK or decline enter the INIT state.
	StateInit // init
	// After sending out a Discover enter SELECTING.
	StateSelecting // selecting
	// After receiving a worthy offer and sending out request for offer enter REQUESTING.
	StateRequesting // requesting
	// On ACK to Request enter BOUND.
	StateBound // bound
	// On extending the lease with the server that granted it enter RENEWING.
	StateRenewing // renewing
	// On extending the lease with any server enter REBINDING.
	StateRebinding // rebinding
	// States below are defined by RFC 2131 and not used by Client nor Server.
	StateInitReboot // init-reboot
	StateRebooting  // rebooting
)

// HasIP returns true if the state indicates the Client has an IP address assigned by server.
func (state ClientState) HasIP() bool {
	return state == StateBound || state == StateRenewing || state == StateRebinding
}

// LeaseStep is the next action to obtain or keep a lease. See [LeaseNext] and [RequestNext].
type LeaseStep uint8

const (
	leaseUndefined LeaseStep = iota // undefined
	// Lease does not expire: nothing to do.
	LeaseKeep // keep
	// Extend lease with the server that granted it. See [Client.BeginRenew].
	LeaseRenew // renew
	// Extend lease with any server. See [Client.BeginRebind].
	LeaseRebind // rebind
	// Lease expired: stop using the address and obtain a new one. See [Client.BeginRequest].
	LeaseRestart // restart
	// A new lease is being requested: wait for a reply. See [Client.Retransmit].
	// Also suits a lease being released, see [Client.Releasing].
	LeaseAwait // await
)

func EncodeOptionString(dst []byte, opt OptNum, data string) (int, error) {
	bdata := unsafe.Slice(unsafe.StringData(data), len(data))
	return EncodeOption(dst, opt, bdata...)
}

func EncodeOption16(dst []byte, opt OptNum, v uint16) (int, error) {
	// See binary.BigEndian.PutUint16()
	return EncodeOption(dst, opt, byte(v>>8), byte(v))
}

func EncodeOption32(dst []byte, opt OptNum, v uint32) (int, error) {
	// See binary.BigEndian.PutUint32()
	return EncodeOption(dst, opt, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func EncodeOption(dst []byte, opt OptNum, data ...byte) (int, error) {
	if len(data) > 255 {
		return 0, lneto.ErrInvalidLengthField
	} else if len(dst) < 2+len(data) {
		return 0, lneto.ErrShortBuffer
	}
	_ = dst[1+len(data)]
	dst[0] = byte(opt)
	dst[1] = byte(len(data))
	copy(dst[2:], data)
	return 2 + len(data), nil
}

type OptNum uint8

// DHCP options. Taken from https://help.sonicwall.com/help/sw/eng/6800/26/2/3/content/Network_DHCP_Server.042.12.htm.
const (
	OptEnd OptNum = 255 // end options

	OptWordAligned                 OptNum = 0  // word-aligned
	OptSubnetMask                  OptNum = 1  // subnet mask
	OptTimeOffset                  OptNum = 2  // Time offset in seconds from UTC
	OptRouter                      OptNum = 3  // N/4 router addresses
	OptTimeServers                 OptNum = 4  // N/4 time server addresses
	OptNameServers                 OptNum = 5  // N/4 IEN-116 server addresses
	OptDNSServers                  OptNum = 6  // N/4 DNS server addresses
	OptLogServers                  OptNum = 7  // N/4 logging server addresses
	OptCookieServers               OptNum = 8  // N/4 quote server addresses
	OptLPRServers                  OptNum = 9  // N/4 printer server addresses
	OptImpressServers              OptNum = 10 // N/4 impress server addresses
	OptRLPServers                  OptNum = 11 // N/4 RLP server addresses
	OptHostName                    OptNum = 12 // Hostname string
	OptBootFileSize                OptNum = 13 // Size of boot file in 512 byte chunks
	OptMeritDumpFile               OptNum = 14 // Client to dump and name of file to dump to
	OptDomainName                  OptNum = 15 // The DNS domain name of the client
	OptSwapServer                  OptNum = 16 // Swap server addresses
	OptRootPath                    OptNum = 17 // Path name for root disk
	OptExtensionFile               OptNum = 18 // Patch name for more BOOTP info
	OptIPLayerForwarding           OptNum = 19 // Enable or disable IP forwarding
	OptSrcrouteenabler             OptNum = 20 // Enable or disable source routing
	OptPolicyFilter                OptNum = 21 // Routing policy filters
	OptMaximumDGReassemblySize     OptNum = 22 // Maximum datagram reassembly size
	OptDefaultIPTTL                OptNum = 23 // Default IP time-to-live
	OptPathMTUAgingTimeout         OptNum = 24 // Path MTU aging timeout
	OptMTUPlateau                  OptNum = 25 // Path MTU plateau table
	OptInterfaceMTUSize            OptNum = 26 // Interface MTU size
	OptAllSubnetsAreLocal          OptNum = 27 // All subnets are local
	OptBroadcastAddress            OptNum = 28 // Broadcast address
	OptPerformMaskDiscovery        OptNum = 29 // Perform mask discovery
	OptProvideMasktoOthers         OptNum = 30 // Provide mask to others
	OptPerformRouterDiscovery      OptNum = 31 // Perform router discovery
	OptRouterSolicitationAddress   OptNum = 32 // Router solicitation address
	OptStaticRoutingTable          OptNum = 33 // Static routing table
	OptTrailerEncapsulation        OptNum = 34 // Trailer encapsulation
	OptARPCacheTimeout             OptNum = 35 // ARP cache timeout
	OptEthernetEncapsulation       OptNum = 36 // Ethernet encapsulation
	OptDefaultTCPTimetoLive        OptNum = 37 // Default TCP time to live
	OptTCPKeepaliveInterval        OptNum = 38 // TCP keepalive interval
	OptTCPKeepaliveGarbage         OptNum = 39 // TCP keepalive garbage
	OptNISDomainName               OptNum = 40 // NIS domain name
	OptNISServerAddresses          OptNum = 41 // NIS server addresses
	OptNTPServersAddresses         OptNum = 42 // NTP servers addresses
	OptVendorSpecificInformation   OptNum = 43 // Vendor specific information
	OptNetBIOSNameServer           OptNum = 44 // NetBIOS name server
	OptNetBIOSDatagramDistribution OptNum = 45 // NetBIOS datagram distribution
	OptNetBIOSNodeType             OptNum = 46 // NetBIOS node type
	OptNetBIOSScope                OptNum = 47 // NetBIOS scope
	OptXWindowFontServer           OptNum = 48 // X window font server
	OptXWindowDisplayManager       OptNum = 49 // X window display manager
	OptRequestedIPaddress          OptNum = 50 // Requested IP address
	OptIPAddressLeaseTime          OptNum = 51 // IP address lease time
	OptOptionOverload              OptNum = 52 // Overload “sname” or “file”
	OptMessageType                 OptNum = 53 // DHCP message type.
	OptServerIdentification        OptNum = 54 // DHCP server identification
	OptParameterRequestList        OptNum = 55 // Parameter request list
	OptMessage                     OptNum = 56 // DHCP error message
	OptMaximumMessageSize          OptNum = 57 // DHCP maximum message size
	OptRenewTimeValue              OptNum = 58 // DHCP renewal (T1) time
	OptRebindingTimeValue          OptNum = 59 // DHCP rebinding (T2) time
	OptVendorClassIdentifier       OptNum = 60 // Vendor class identifier
	OptClientIdentifier            OptNum = 61 // Client identifier

)

type Op byte

const (
	opUndefined Op = iota // undefined
	OpRequest             // request
	OpReply               // reply
)

type MessageType uint8

const (
	msg         MessageType = iota // undefined
	MsgDiscover                    // discover
	MsgOffer                       // offer
	MsgRequest                     // request
	MsgDecline                     // decline
	MsgAck                         // ack
	MsgNack                        // nak
	MsgRelease                     // release
	MsgInform                      // inform
)

// Flags is the flags field of the DHCP header. See [Frame.Flags].
type Flags uint16

// FlagBroadcast asks the server to broadcast its replies to a client with no address yet.
const FlagBroadcast Flags = 0x8000
