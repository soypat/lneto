package xnet

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/arp"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/dns/edns0"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/internet"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/ipv4/icmpv4"
	"github.com/soypat/lneto/ntp"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

const (
	minTCPBuffer = 256
	icmpEchoSize = 64
)

type StackAsync struct {
	mu       sync.Mutex
	hostname string
	link     internet.StackEthernet
	ip4      internet.StackIPv4

	arp      arp.Handler
	icmp     icmpv4.Client
	icmp6buf []byte
	udps     internet.StackPortsMACFiltered
	tcps     internet.StackPortsMACFiltered

	defaultValidator lneto.Validator

	dhcpUDP internet.StackUDPPort
	dhcp    dhcpv4.Client
	// dhcpReqAt is when the last DHCP exchange began or last sent its DISCOVER again, of mono. dhcpLeaseAt is when the lease
	// being extended was requested or, without one, when the last exchange began. See [StackAsync.dhcpv4StateStart].
	dhcpReqAt, dhcpLeaseAt int64
	dhcpSentAt             int64 // When the last DHCP exchange began or last sent its message again.

	arpt subnetTable

	dnsUDP  internet.StackUDPPort
	dns     dns.Client
	ednsopt dns.Resource
	dnssv   netip.Addr

	// ephPort drives sequential ephemeral-port allocation (see
	// [StackAsync.ephemeralPort]); zero means not yet seeded.
	ephPort uint32

	ntpUDP internet.StackUDPPort
	ntp    ntp.Client

	userUDPs []internet.StackUDPPort

	sysprec int8 // NTP system precision.

	mono internal.Monotonic
	prng uint32
	key  [16]byte // See [tcp.ISN].
	// kprng is the input to keyed hash for unpredictable numbers, see [StackAsync.sprand32]. Not reset so as not to repeat them.
	kprng uint64

	addrBuf [6]byte // Temporary buffer for As4()/HardwareAddr6() results to avoid heap escapes.

	stats Statistics

	ipv6enabled bool
	stack6      Stack6

	log internal.Logger
}

type StackConfig struct {
	HardwareAddress [6]byte
	StaticAddress4  [4]byte
	StaticAddress6  [16]byte

	IPv6Stack Stack6

	DNSServer netip.Addr
	NTPServer netip.Addr
	// RandSeed used to generate pseudo-random numbers for protocol functioning. See [StackConfig.Entropy].
	RandSeed int64
	// Entropy reads from a source of true randomness to dst. Must return data read n=len(dst) or an error indicating why buffer was not filled.
	// "Good" entropy is required for compliance with RFC 6528 ISN generation.
	// If not set RandSeed is used in its stead: attackers that guess it may then spoof TCP, DNS and DHCP.
	Entropy func(dst []byte) (n int, _ error)
	// Hostname is used for DHCP hostname and ICMP ID.
	Hostname string

	EthernetTxCRC32Update func(crc uint32, b []byte) uint32

	// ICMPQueueLimit sets maximum number of input/output packets queued for processing.
	// If set to zero ICMP cannot be enabled on the stack.
	ICMPQueueLimit int
	// PassivePeers limits how many subnet peers the stack passively learns MAC addresses for.
	// Passively learned entries skip ARP round-trips on the first DialTCP/DialUDP to that peer.
	PassivePeers int

	// MaxActiveTCPPorts and MaxActiveUDPPorts are a memory guardrail to limit
	// number of simultaneous open TCP/UDP ports. The memory impact at the stack level
	// of a port corresponds to ~64 bytes excluding the registered StackNode i.e: [tcp.Conn] or [udp.Conn].
	MaxActiveTCPPorts, MaxActiveUDPPorts uint16
	// MTU sets the maximum transmission unit, which is the maximum size of the Ethernet payload
	// not including ethernet header, ethernet CRC. It is determined by the NIC hardware and the route the packets take over the network.
	// By far the most common value for MTU is 1500 as specified by IEEE 802.3. Jumbo/TUN MTUs up to 65535 allowed.
	MTU uint16
	// MaxDNSLookups limits how many DNS lookups may be active at once. Zero defaults to 2.
	// CNAME restart/hops happen over a single lookup.
	MaxDNSLookups uint16
	// Accept multicast ethernet and IP packets. Needed for MDNS.
	AcceptMulticast bool
	// Accept broadcast IPv4 packets. Needed for managing access points.
	// DHCPv4 servers need only [StackAsync.RegisterUDPBroadcast4].
	AcceptIPv4Broadcast bool
	// Nanotime provides a monotonic time source to StackAsync. Since Nanotime is required for secure TCP operation
	// if not provided will use [time.Since] in its stead.
	Nanotime func() int64
	// Logger receives the stack's Debug and DebugErr output. A nil Logger silences
	// them; the heap allocation probe still runs so allocation bisection keeps working.
	Logger *slog.Logger
}

func (cfg *StackConfig) id() uint16 {
	return uint16(cfg.Hostname[len(cfg.Hostname)-1] - '0')
}

func (s *StackAsync) Hostname() string {
	return s.hostname
}

// IngressEthernet receives an Ethernet frame from the network and processes it through the stack. The frame should include the Ethernet header and payload and CRC if enabled.
func (s *StackAsync) IngressEthernet(ethernetFrame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.TotalReceived += uint64(len(ethernetFrame))
	debugPacket("IN ", ethernetFrame)
	err := s.link.Demux(ethernetFrame, 0)
	if err == nil {
		s.arpt.learnFromIngressEthernet(ethernetFrame)
	}
	return err
}

// EgressEthernet writes the next ethernet frame to send into dstEthernetFrame from the stack.
// The length of dstEthernetFrame should be at least MTU + Ethernet header (14) + CRC (4 if enabled).
func (s *StackAsync) EgressEthernet(dstEthernetFrame []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.link.Encapsulate(dstEthernetFrame, -1, 0)
	s.stats.TotalSent += uint64(n)
	if n > 0 {
		debugPacket("OUT", dstEthernetFrame[:n])
	}
	return n, err
}

// IngressIP processes an incoming IP frame through the stack and omits ethernet header processing.
func (s *StackAsync) IngressIP(ipFrame []byte) error {
	if len(ipFrame) < 1 {
		return lneto.ErrTruncatedFrame
	}
	version := ipFrame[0] >> 4
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.TotalReceived += uint64(len(ipFrame))
	switch version {
	case 4:
		return s.ip4.Demux(ipFrame, 0)
	case 6:
		if s.ipv6enabled {
			return s.stack6.IngressIPv6(ipFrame)
		}
	}
	return lneto.ErrPacketDrop
}

// EgressIP writes the next IP frame to send into dstIPFrame from the stack. The length of dstIPFrame should be at least MTU.
func (s *StackAsync) EgressIP(dstIPFrame []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mtu := s.link.MTU()
	if len(dstIPFrame) < mtu {
		return 0, lneto.ErrShortBuffer
	}
	// Clip to MTU so downstream layers cannot emit an IP datagram larger than the
	// link MTU (mirrors StackEthernet.Encapsulate). This also bounds the TCP frame
	// budget, so the advertised MSS becomes MTU-ipHdr-20 instead of the buffer size.
	dstIPFrame = dstIPFrame[:mtu]
	n, err := s.ip4.Encapsulate(dstIPFrame, 0, 0)
	if s.ipv6enabled && n == 0 {
		n, err = s.stack6.EgressIPv6(dstIPFrame)
	}
	s.stats.TotalSent += uint64(n)
	return n, err
}

// MTU is the Maximum Transmission Unit of the stack corresponding
// to the maximum payload size of an ethernet frame that can be sent through the stack.
// Important to note that the actual ethernet frame size is MTU + Ethernet header (14) + CRC (4 if enabled), this is known as the Maximum Frame Length.
func (s *StackAsync) MTU() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link.MTU()
}

func (s *StackAsync) Reset(cfg StackConfig) (err error) {
	ipv6Enabled := cfg.IPv6Stack != nil
	if cfg.RandSeed == 0 || cfg.Hostname == "" || cfg.PassivePeers > 255 {
		return lneto.ErrInvalidConfig
	} else if !internal.IsZeroed(cfg.StaticAddress6) && !ipv6Enabled {
		return lneto.ErrBug // Forgot to EnableIPv6 after setting static IPv6 address.
	}
	mac := cfg.HardwareAddress
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prng = max(uint32(cfg.RandSeed), 1) // Zero would yield zeros only.
	s.hostname = cfg.Hostname
	s.log = internal.MakeLogger(cfg.Logger)
	// Treat last character of hostname as number.
	id := cfg.id()
	linkNodes := 2 // ARP and IPv4 nodes
	s.ipv6enabled = ipv6Enabled
	s.stack6 = nil
	s.mono.Config(cfg.Nanotime)
	if cfg.Entropy != nil {
		n, err := cfg.Entropy(s.key[:])
		if err == nil && n != len(s.key) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return err
		}
	} else {
		// Best attempt at randomness.
		binary.LittleEndian.PutUint64(s.key[:], uint64(cfg.RandSeed))
		binary.LittleEndian.PutUint64(s.key[8:], uint64(s.mono.Nanotime()))
	}

	if s.ipv6enabled {
		linkNodes = 3 // IPv6
		err = cfg.IPv6Stack.Reset6(&cfg)
		if err != nil {
			s.ipv6enabled = false
			return err
		}
	}
	s.stack6 = cfg.IPv6Stack
	ecfg := internet.StackEthernetConfig{
		MTU:         int(cfg.MTU),
		MaxNodes:    linkNodes,
		MAC:         mac,
		Gateway:     ethernet.BroadcastAddr(),
		AppendCRC32: cfg.EthernetTxCRC32Update != nil,
		CRC32Update: cfg.EthernetTxCRC32Update,
	}
	err = s.link.Configure(ecfg)
	if err != nil {
		return err
	}
	if cfg.PassivePeers == 0 {
		s.link.OnEncapsulate(nil)
	} else {
		s.link.OnEncapsulate(s.arpt.patchEgressMAC)
	}
	const ipNodes = 3 // 3 IP protocols possible: UDP, TCP, ICMP.
	err = s.ip4.Reset(&s.defaultValidator, ipNodes)
	if err != nil {
		return err
	}
	s.ip4.SetAddr4(cfg.StaticAddress4)
	s.setAcceptMulticast4(cfg.AcceptMulticast)
	s.ip4.SetAcceptBroadcast4(cfg.AcceptIPv4Broadcast)
	s.ip4.SetBroadcastPorts4(&s.udps) // DHCP client and RegisterUDPBroadcast4 nodes.
	s.arpt.passivePeers = uint8(cfg.PassivePeers)
	s.arpt.subnet4 = ipv4.Prefix{} // Not in resetARP: SetHardwareAddr keeps the subnet.
	err = s.resetARP()
	if err != nil {
		return err
	}
	udpConns := 3 + cfg.MaxActiveUDPPorts // DHCP, DNS, NTP + user-registered.
	s.udps.ResetUDP(udpConns)
	s.dhcp.Abort() // Not registered anymore and lease times do not hold for the new clock.

	internal.SliceReuse(&s.userUDPs, int(cfg.MaxActiveUDPPorts))
	s.userUDPs = s.userUDPs[:cfg.MaxActiveUDPPorts]
	clear(s.userUDPs)

	// Enable TCP if connections present.
	if cfg.MaxActiveTCPPorts > 0 {
		s.tcps.ResetTCP(cfg.MaxActiveTCPPorts)
		err = s.ip4.Register4(&s.tcps)
		if err != nil {
			return err
		}
	}

	// Now setup stacks.
	// ARP registered in resetARP.
	err = s.link.RegisterEthernet(&s.ip4) // IPv4
	if err != nil {
		return err
	}

	err = s.ip4.Register4(&s.udps)
	if err != nil {
		return err
	}
	if cfg.ICMPQueueLimit > 0 {
		err = s.icmp.Configure(icmpv4.ClientConfig{
			ResponseQueueBuffer: make([]byte, cfg.ICMPQueueLimit*icmpEchoSize),
			ResponseQueueLimit:  cfg.ICMPQueueLimit,
			HashSeed:            s.prand32(),
			ID:                  id,
		})
		if err != nil {
			return err
		}
	}
	var timebuf [4]int64
	s.sysprec = ntp.CalculateSystemPrecision(nil, timebuf[:])
	s.stats = Statistics{}
	if cfg.DNSServer.IsValid() {
		s.dnssv = cfg.DNSServer
	}
	maxDNSLookups := cfg.MaxDNSLookups
	if maxDNSLookups == 0 {
		maxDNSLookups = 2
	}
	// port selected from stochastic source later on.
	err = s.dns.Configure(dns.ClientConfig{LocalPort: dns.ClientPort, MaxLookups: maxDNSLookups})
	if err != nil {
		return err
	}
	if s.ipv6enabled {
		err = s.link.RegisterEthernet(s.stack6.IPv6Stack())
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *StackAsync) resetARP() error {
	mac := s.link.HardwareAddr6()
	addr := s.ip4.Addr4()
	proto := ethernet.TypeIPv4
	err := s.arp.Reset(arp.HandlerConfig{
		HardwareAddr: mac[:],
		ProtocolAddr: addr[:],
		MaxQueries:   5,
		MaxPending:   5,
		HardwareType: 1,
		ProtocolType: proto,
	})
	if err != nil {
		return err
	}
	s.arpt.reset(10, s.arpt.passivePeers)
	s.arp.SetOnResolveCallback(s.arpt.onResolve)
	err = s.link.RegisterEthernet(&s.arp)
	if err != nil {
		return err
	}
	return nil
}

// krandRead fills buf with keyed hash "randomness" with [StackAsync.krand32].
func (s *StackAsync) krandRead(buf []byte) {
	i := 0
	for ; i+3 < len(buf); i += 4 {
		binary.LittleEndian.PutUint32(buf[i:], s.krand32())
	}
	v := s.krand32()
	for i < len(buf) {
		buf[i] = byte(v >> (8 * (i % 4)))
		i++
	}
}

// Prand32 generates a pseudo random 32-bit unsigned integer from the internal state and advances the seed.
func (s *StackAsync) Prand32() (randval uint32) {
	s.mu.Lock()
	randval = s.prand32()
	s.mu.Unlock()
	return randval
}

// ephemeralPort returns the next port of the IANA dynamic range (49152-65535,
// RFC 6335 §6), allocated sequentially from a random per-stack start so a port is
// revisited only after the full 16384-port cycle. Random selection instead reuses
// a recent port at birthday-paradox rates, and a reused 4-tuple can collide with
// state the previous conversation left behind (a TIME-WAIT, a NAT flow entry)
// which swallows the new SYN.
func (s *StackAsync) ephemeralPort() uint16 {
	s.mu.Lock()
	if s.ephPort == 0 {
		s.ephPort = s.krand32()%16384 | 1
	}
	port := 49152 + s.ephPort%16384
	s.ephPort++
	s.mu.Unlock()
	return uint16(port)
}

// prand32 is cheap and predictable: any output discloses the ones that follow and RandSeed. Use [StackAsync.sprand32] for numbers sent over the network.
func (s *StackAsync) prand32() uint32 {
	/* Algorithm "xor" from p. 4 of Marsaglia, "Xorshift RNGs" */
	seed := internal.Prand32(s.prng)
	s.prng = seed
	return seed
}

// krand32 returns non-zero keyed hash of a counter. Output does not disclose the key nor the counter.
// Use for numbers others must not guess. Not used for key material, instead use entropy source.
func (s *StackAsync) krand32() uint32 {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], s.kprng)
	s.kprng++
	return max(uint32(internal.SipHash24(&s.key, buf[:])), 1)
}

func (s *StackAsync) SetAddr4(addr [4]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setIPAddr4(addr)
}

func (s *StackAsync) setIPAddr4(addr [4]byte) error {
	s.ip4.SetAddr4(addr)
	return s.arp.UpdateProtoAddr(addr[:])
}

func (s *StackAsync) Addr4() [4]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ip4.Addr4()
}

func (s *StackAsync) SetAddr6(addr [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipv6enabled {
		return s.stack6.SetAddr6(addr)
	}
	return lneto.ErrUnsupported
}

func (s *StackAsync) Addr6() [16]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipv6enabled {
		return s.stack6.Addr6()
	}
	return [16]byte{}
}

func (s *StackAsync) SetSubnet4(addr [4]byte, prefixBits uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.arpt.subnet4 = ipv4.PrefixFrom(addr, prefixBits)
}

func (s *StackAsync) SetHardwareAddr(hw [6]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.link.SetHardwareAddr6(hw)
	return s.resetARP()
}

func (s *StackAsync) HardwareAddr() (hw [6]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link.HardwareAddr6()
}

func (s *StackAsync) SetGatewayHardwareAddr(gwhw [6]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.link.SetGateway6(gwhw)
}

func (s *StackAsync) GatewayHardwareAddr() [6]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link.Gateway6()
}

func (s *StackAsync) IsIPv6Enabled() bool {
	s.mu.Lock()
	enabled := s.ipv6enabled
	s.mu.Unlock()
	return enabled
}

// EnableICMP registers an ICMP handler to the stack when enabled is true.
// If enabled=false the currently registered ICMP handler is unregistered and state reset.
func (s *StackAsync) EnableICMP(enabled bool) (err error) {
	if s.icmp.IncomingEchoCapacity() == 0 {
		err = lneto.ErrInvalidConfig
		enabled = false // ensure aborted.
	}
	if enabled {
		if !s.ip4.IsRegistered4(lneto.IPProtoICMP) {
			err = s.ip4.Register4(&s.icmp)
		}
	} else {
		s.icmp.Abort()
	}
	if s.ipv6enabled {
		if err2 := s.stack6.EnableICMP6(enabled); err2 != nil && err == nil {
			err = err2
		}
	}
	return err
}

func (s *StackAsync) DialUDP(conn *udp.Conn, localPort uint16, addrp netip.AddrPort) (err error) {
	addr := addrp.Addr()
	if addr.Is4() {
		return s.DialUDP4(conn, localPort, addrp.Addr().As4(), addrp.Port())
	} else if s.ipv6enabled && addr.Is6() {
		// stack6 is guarded by s.mu (the single stack lock), just like the IPv4
		// path locks inside DialUDP4. Hold it here so the port-handler mutation is
		// serialized against the Ingress/Egress demux.
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.stack6.DialUDP6(conn, localPort, addr.As16(), addrp.Port())
	}
	return lneto.ErrInvalidAddr
}

func (s *StackAsync) DialTCP(conn *tcp.Conn, localPort uint16, raddrp netip.AddrPort) (err error) {
	addr := raddrp.Addr()
	if addr.Is4() {
		return s.DialTCP4(conn, localPort, raddrp.Addr().As4(), raddrp.Port())
	} else if s.ipv6enabled && addr.Is6() {
		// stack6 is guarded by s.mu (the single stack lock), just like the IPv4
		// path locks inside DialTCP4. Hold it here so the port-handler mutation is
		// serialized against the Ingress/Egress demux. Use the unlocked prand32
		// since we already hold s.mu (Prand32 would deadlock).
		s.mu.Lock()
		defer s.mu.Unlock()
		raddr := addr.As16()
		laddr := s.stack6.Addr6()
		return s.stack6.DialTCP6(conn, localPort, raddr, raddrp.Port(), tcp.ISN(&s.key, s.mono.Nanotime(), laddr[:], raddr[:], localPort, raddrp.Port()))
	}
	return lneto.ErrInvalidAddr
}

func (s *StackAsync) DialUDP4(conn *udp.Conn, localPort uint16, raddr [4]byte, rport uint16) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mac, err := s.arpt.hwDynamicResolve(raddr, &s.arp)
	if err != nil {
		return err
	}
	err = conn.Open(localPort, netip.AddrPortFrom(netip.AddrFrom4(raddr), rport))
	if err != nil {
		return err
	}
	err = s.udps.RegisterMACFiltered(conn, mac)
	if err != nil {
		conn.Abort()
		return err
	}
	return nil
}

func (s *StackAsync) DialTCP4(conn *tcp.Conn, localPort uint16, raddr [4]byte, rport uint16) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mac, err := s.arpt.hwDynamicResolve(raddr, &s.arp)
	if err != nil {
		return err
	}
	err = conn.OpenActive(localPort, netip.AddrPortFrom(netip.AddrFrom4(raddr), rport), s.isn4(raddr[:], rport, localPort))
	if err != nil {
		return err
	}
	err = s.tcps.RegisterMACFiltered(conn, mac) // MAC is set later on by ARP response arriving to our network.
	if err != nil {
		conn.Abort()
		return err
	}
	return nil
}

func (s *StackAsync) ListenTCP4(conn *tcp.Conn, localPort uint16) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = conn.OpenListen(localPort, s.isn4(conn.RemoteAddr(), uint16(s.prand32()), localPort))
	if err != nil {
		return err
	}
	err = s.tcps.RegisterMACFiltered(conn, nil)
	if err != nil {
		conn.Abort()
		return err
	}
	return nil
}

func (s *StackAsync) isn4(raddr []byte, rport, lport uint16) tcp.Value {
	var localaddr [10]byte
	ip4 := s.ip4.Addr4()
	localmac := s.link.HardwareAddr6()
	copy(localaddr[:], ip4[:])
	copy(localaddr[4:], localmac[:]) // MAC is added safety against spoofers.
	if len(raddr) == 0 {
		raddr = s.addrBuf[:] // use garbage in addrBuf.
	}
	return tcp.ISN(&s.key, s.mono.Nanotime(), localaddr[:], raddr, lport, rport)
}

// ListenerISS returns a [tcp.Listener.Reset] ISS func keyed by the stack's ISN key. It does not lock the stack.
func (s *StackAsync) ListenerISS() func(local, remote netip.AddrPort) tcp.Value {
	s.mu.Lock()
	key := s.key
	mono := s.mono
	s.mu.Unlock()
	return func(local, remote netip.AddrPort) tcp.Value {
		var laddr, raddr [16]byte
		nl := putAddr(&laddr, local.Addr())
		nr := putAddr(&raddr, remote.Addr())
		return tcp.ISN(&key, mono.Nanotime(), laddr[:nl], raddr[:nr], local.Port(), remote.Port())
	}
}

// putAddr writes addr's 4 or 16 byte representation into dst and returns its length.
func putAddr(dst *[16]byte, addr netip.Addr) int {
	if addr.Is4() {
		a4 := addr.As4()
		return copy(dst[:], a4[:])
	}
	*dst = addr.As16()
	return 16
}

func (s *StackAsync) RegisterListenerTCP(listener *tcp.Listener) (err error) {
	// TODO(pato): Possible to forward both IPv4 and IPv6 packets to the listener and have it selectively mux out correctly?
	// Can try changing listener to inspect carrierData on demux and get the IPversion to know which tcp.Conns match the IP version.
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcps.RegisterMACFiltered(listener, nil)
}

// RegisterUDP4 registers a StackNode on a UDP port with the given remote address and port.
// The StackUDPPort wrapping is handled internally. The number of user-registered UDP ports
// is limited by [StackConfig.MaxActiveUDPPorts].
func (s *StackAsync) RegisterUDP4(node lneto.StackNode, remoteAddr [4]byte, remotePort uint16) error {
	raddr := remoteAddr[:]
	if remoteAddr == [4]byte{} {
		raddr = nil
	}
	return s.registerUDP4(node, raddr, remotePort, false)
}

// RegisterUDPBroadcast4 is [StackAsync.RegisterUDP4] for any remote address that also has node receive
// IPv4 broadcasts until its registration ends, i.e. its ConnectionID changes. Used by DHCP servers.
func (s *StackAsync) RegisterUDPBroadcast4(node lneto.StackNode, remotePort uint16) error {
	return s.registerUDP4(node, nil, remotePort, true)
}

func (s *StackAsync) registerUDP4(node lneto.StackNode, raddr []byte, remotePort uint16, broadcast bool) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := 0
	for idx < len(s.userUDPs) && !s.userUDPs[idx].IsClosed() {
		idx++
	}
	if idx == len(s.userUDPs) {
		return lneto.ErrExhausted
	}
	port := &s.userUDPs[idx]
	port.SetStackNode(node, raddr, remotePort)
	if broadcast {
		err = s.udps.RegisterBroadcast(port, nil)
	} else {
		err = s.udps.RegisterMACFiltered(port, nil)
	}
	if err != nil {
		*port = internet.StackUDPPort{} // Leave port for others.
	}
	return err
}

func (s *StackAsync) RegisterListenerUDP(conn *udp.Conn) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udps.RegisterMACFiltered(conn, nil)
}

func (s *StackAsync) RegisterListenerTCP6(listener *tcp.Listener) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ipv6enabled {
		return lneto.ErrUnsupported
	}
	return s.stack6.RegisterListenerTCP6(listener)
}

func (s *StackAsync) RegisterListenerUDP6(conn *udp.Conn) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ipv6enabled {
		return lneto.ErrUnsupported
	}
	return s.stack6.RegisterListenerUDP6(conn)
}

var (
	errDNSv6Transport = errors.New("DNS query over IPv6 transport not supported; configure an IPv4 DNS server")
	errNoDNSServer    = errors.New("no DNS server- did DHCP complete? You can set a predetermined DNS server in Stack configuration")
)

// newDNSTxid returns a txid that is non-zero, unused by active lookups and unpredictable.
func (s *StackAsync) newDNSTxid() uint16 {
	return s.dns.NextFreeTxid(s.dnsRand16())
}

// dnsRand16 returns secure keyed hash to prevent spoofing attacks via DNS port/txid.
func (s *StackAsync) dnsRand16() uint16 { return uint16(s.krand32()) }

// LookupIPStart starts host resolution for type dns.TypeA/dns.TypeAAAA returning the lookup key for [StackAsync.LookupIPResult].
// nAns limits answer records decoded from response; CNAME records precede addresses so leave headroom for them.
// Up to [StackConfig.MaxDNSQueries] lookups may be active at once after which [lneto.ErrExhausted] is returned.
// The lookup txid must be "released" after completion/end with [StackAsync.LookupIPPop].
func (s *StackAsync) LookupIPStart(host dns.Name, qtype dns.Type, nAns uint16) (txid uint16, err error) {
	// No defer: TinyGo will not inline functions with defer and emits unlock code per return.
	s.mu.Lock()
	txid, err = s.lookupIPStart(host, qtype, nAns)
	s.mu.Unlock()
	return txid, err
}

// dnsServer returns the DNS server address, written under s.mu by [StackAsync.AssimilateDHCPv4].
func (s *StackAsync) dnsServer() netip.Addr {
	s.mu.Lock()
	addr := s.dnssv
	s.mu.Unlock()
	return addr
}

func (s *StackAsync) lookupIPStart(host dns.Name, qtype dns.Type, nans uint16) (txid uint16, err error) {
	if !s.dnssv.IsValid() {
		return 0, errNoDNSServer
	} else if !s.dnssv.Is4() {
		return 0, errDNSv6Transport
	} else if s.dns.NumLookups() == s.dns.MaxLookups() {
		return 0, lneto.ErrExhausted
	}
	if s.dns.NumLookups() == 0 {
		// Client is idle, randomize port for spoof attack protection (RFC 5452).
		const ports2check = 16 // O(n*m), keep small
		const increment = 4    // sometimes ports occupied in consecutive batches.
		const lim = math.MaxUint16 - 1024 - ports2check*increment
		startport := 1024 + s.dnsRand16()%lim
		port := s.udps.NextFreePort(startport, increment, ports2check)
		if port == 0 {
			return 0, lneto.ErrExhausted // This should be quite rare.
		}
		err = s.dns.Configure(dns.ClientConfig{LocalPort: port, MaxLookups: uint16(s.dns.MaxLookups())})
		if err != nil {
			return 0, err
		}
		*(*[4]byte)(s.addrBuf[:4]) = s.dnssv.As4()
		s.dnsUDP.SetStackNode(&s.dns, s.addrBuf[:4], dns.ServerPort)
		err = s.udps.RegisterMACFiltered(&s.dnsUDP, nil)
		if err != nil {
			return 0, err
		}
	}
	// EDNS0 buffer size: MTU minus overhead for IP+UDP headers and safety margin.
	// 100 bytes covers IPv4 max header (60) + UDP (8) + 32 byte margin.
	edns0.SetResource(&s.ednsopt, uint16(s.link.MTU())-100, 0, 0, nil)
	txid = s.newDNSTxid()
	err = s.dns.LookupStart(txid, dns.LookupConfig{
		Questions: []dns.Question{
			{
				Name:  host,
				Type:  qtype,
				Class: dns.ClassINET,
			},
		},
		Additional: []dns.Resource{
			s.ednsopt,
		},
		EnableRecursion: true,
		// CNAME records occupy answer slots before the addresses they alias.
		MaxResponseAnswers: nans,
	})
	if err != nil {
		return 0, err
	}
	return txid, nil
}

// LookupIPFollowCNAME restarts lookup txid if response held CNAME but no address.
func (s *StackAsync) LookupIPFollowCNAME(txid uint16) (newTxid uint16, err error) {
	s.mu.Lock()
	newTxid = s.newDNSTxid()
	err = s.dns.LookupCanonicalRestart(txid, newTxid)
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return newTxid, nil
}

// LookupIPPop removes the lookup txid, freeing it for another lookup, and reports on query(lookup) state.
// ok is false if no such lookup is active. Every lookup started must be popped.
func (s *StackAsync) LookupIPPop(txid uint16) (state dns.StateClientQuery, ok bool) {
	s.mu.Lock()
	state, ok = s.dns.LookupPop(txid)
	s.mu.Unlock()
	return state, ok
}

// LookupIPPeek checks on query txid returning the actual query(lookup) state.
func (s *StackAsync) LookupIPPeek(txid uint16) (state dns.StateClientQuery, ok bool) {
	s.mu.Lock()
	state, ok = s.dns.LookupPeek(txid)
	s.mu.Unlock()
	return state, ok
}

// LookupIPResponse returns the [dns.Message] containing the response for query txid.
// resp [dns.Message] is owned by the stack and only valid until the next Lookup method is called on txid.
func (s *StackAsync) LookupIPResponse(txid uint16) (resp *dns.Message, flags dns.HeaderFlags, ok bool) {
	s.mu.Lock()
	resp, flags, ok = s.dns.LookupResponse(txid)
	s.mu.Unlock()
	return resp, flags, ok
}

// LookupIPResult reads addresses answers of lookup txid into dst and returns how many were written.
// If answer is CNAME with no address, see [StackAsync.LookupIPFollowCNAME].
func (s *StackAsync) LookupIPResult(txid uint16, dst []netip.Addr) (n int, state dns.StateClientQuery, err error) {
	s.mu.Lock()
	n, state, err = s.dns.LookupIPAnswers(txid, dst)
	s.mu.Unlock()
	return n, state, err
}

// DHCPv4Config configures a request for a new lease. See [StackAsync.DHCPv4Start].
type DHCPv4Config struct {
	// RequestedAddr is suggested to the server. Zero omits it.
	RequestedAddr [4]byte
	// Hostname sent to the server. Empty uses [StackConfig.Hostname].
	Hostname string
	// ClientID identifies the client throughout the lease. Empty uses the hardware address, see [dhcpv4.RequestConfig].
	ClientID []byte
}

var (
	errDHCPNoLease = errors.New("no DHCP lease")
	// dhcpBroadcastMAC is the read-only destination of DHCP messages not sent to a known server.
	dhcpBroadcastMAC = ethernet.BroadcastAddr()
)

// DHCPv4Start starts an exchange to obtain a new lease and returns the xid that identifies it.
// Drops the current lease and any ongoing exchange. Replies are broadcast if the stack has an IPv4 address.
// See [StackAsync.DHCPv4Peek] and [StackAsync.DHCPv4Lease].
func (s *StackAsync) DHCPv4Start(cfg DHCPv4Config) (xid uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = s.hostname
	}
	xid = s.krand32()
	err = s.dhcp.BeginRequest(xid, dhcpv4.RequestConfig{
		RequestedAddr:      cfg.RequestedAddr,
		ClientHardwareAddr: s.link.HardwareAddr6(),
		Hostname:           hostname,
		ClientID:           cfg.ClientID,
		Broadcast:          s.ip4.Addr4() != [4]byte{}, // Stack drops unicast to the offered address.
	})
	if err != nil {
		return 0, err
	}
	_, err = s.registerDHCPv4(xid, dhcpBroadcastMAC[:])
	if err != nil {
		s.dhcp.Abort() // Would never be sent.
		return 0, err
	}
	now := s.mono.Nanotime()
	s.dhcpReqAt, s.dhcpSentAt, s.dhcpLeaseAt = now, now, now
	return xid, nil
}

// dhcpv4Renew starts an exchange to extend the lease with the server that granted it, resolving its
// hardware address over ARP. Returns [lneto.ErrBadState] without a lease or while rebinding, and
// [lneto.ErrAlreadyRegistered] if another node took the DHCP client port.
func (s *StackAsync) dhcpv4Renew(now int64) (xid uint32, err error) {
	leaseStart := s.dhcpv4StateStart()
	xid = s.krand32()
	err = s.dhcp.BeginRenew(xid)
	if err != nil {
		return 0, err
	}
	s.dhcpReqAt, s.dhcpSentAt, s.dhcpLeaseAt = now, now, leaseStart
	return s.registerDHCPv4Server(xid)
}

// dhcpv4Rebind starts an exchange to extend the lease with any server. Returns [lneto.ErrBadState]
// without a lease and [lneto.ErrAlreadyRegistered] if another node took the DHCP client port.
func (s *StackAsync) dhcpv4Rebind(now int64) (xid uint32, err error) {
	leaseStart := s.dhcpv4StateStart()
	xid = s.krand32()
	err = s.dhcp.BeginRebind(xid)
	if err != nil {
		return 0, err
	}
	s.dhcpReqAt, s.dhcpSentAt, s.dhcpLeaseAt = now, now, leaseStart
	return s.registerDHCPv4(xid, dhcpBroadcastMAC[:])
}

// DHCPv4Maintain requests to extend the DHCPv4 lease if due: from T1 to the server that granted it, from T2 to any,
// see [dhcpv4.LeaseNext]. While a lease is being requested sends unanswered messages again after about 1 second, doubling
// each time, see [dhcpv4.RequestNext]. Does not block: call again after wait or sooner. The returned step is one of:
//   - [dhcpv4.LeaseRenew], [dhcpv4.LeaseRebind]: lease is kept. err is set if a request was due and could not be sent.
//   - [dhcpv4.LeaseKeep]: lease does not expire. No need to call again.
//   - [dhcpv4.LeaseAwait]: a new lease is being requested, or the lease released, see [StackAsync.DHCPv4Close].
//   - [dhcpv4.LeaseRestart]: no lease, i.e. expired, refused by server or server is gone since its offer.
//     Stop using its address and request a new one.
//
// An extended lease may carry other parameters, see [StackAsync.DHCPv4Lease].
func (s *StackAsync) DHCPv4Maintain() (step dhcpv4.LeaseStep, wait time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.mono.Nanotime()
	step, wait = s.dhcpv4Next(now)
	if wait > 0 {
		return step, wait, nil
	}
	switch step { // Due.
	case dhcpv4.LeaseKeep:
		return step, 0, nil
	case dhcpv4.LeaseRestart:
		if s.dhcp.State() != dhcpv4.StateClosed { // Keep the refused exchange for DHCPv4Peek.
			s.dhcp.Abort()
		}
		return step, 0, nil
	case dhcpv4.LeaseRenew:
		_, err = s.dhcpv4Renew(now)
	case dhcpv4.LeaseRebind:
		_, err = s.dhcpv4Rebind(now)
	case dhcpv4.LeaseAwait:
		s.dhcpv4Retransmit(s.dhcp.XID(), now)
	}
	step, wait = s.dhcpv4Next(now)
	return step, wait, err
}

// dhcpv4Next returns the next step to obtain or keep the lease at time now of mono, due if wait is zero.
func (s *StackAsync) dhcpv4Next(now int64) (step dhcpv4.LeaseStep, wait time.Duration) {
	state := s.dhcp.State()
	elapsed, sinceSent := time.Duration(now-s.dhcpv4StateStart()), time.Duration(now-s.dhcpSentAt)
	if !state.HasIP() {
		return dhcpv4.RequestNext(state, elapsed, sinceSent, s.dhcp.XID())
	}
	var l dhcpv4.Lease
	s.dhcp.Lease(&l)
	lease := l.IPLeaseSeconds()
	step, wait = dhcpv4.LeaseNext(state, l.RenewalSeconds(), l.RebindingSeconds(), lease, elapsed, sinceSent)
	if s.dhcp.Releasing() && step != dhcpv4.LeaseRestart {
		// RELEASE is written on egress: poll for it until the lease expires, after which the address is no longer ours.
		wait = time.Second
		if step != dhcpv4.LeaseKeep {
			wait = min(wait, time.Duration(lease)*time.Second-elapsed)
		}
		return dhcpv4.LeaseAwait, wait
	}
	return step, wait
}

// dhcpv4StateStart returns when the lease was requested, from which its times count. See RFC 2131 section 4.4.1.
// Without a lease returns when the message of the current state was first sent.
func (s *StackAsync) dhcpv4StateStart() int64 {
	switch s.dhcp.State() {
	case dhcpv4.StateRequesting, dhcpv4.StateBound:
		return s.dhcpReqAt // Requested, obtained or extended by the last exchange.
	}
	return s.dhcpLeaseAt
}

// DHCPv4Close releases the lease to the server that granted it, resolving its hardware address over ARP: the RELEASE
// is sent on egress, see [dhcpv4.Client.Close]. The stack keeps its address, needed to send it: stop using the address
// once [StackAsync.DHCPv4Peek] of xid returns [dhcpv4.StateClosed]. Without a lease ends any exchange and returns a zero
// xid. On error the lease is dropped without notifying the server.
func (s *StackAsync) DHCPv4Close() (xid uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	leaseStart := s.dhcpv4StateStart()
	s.dhcp.Close(s.krand32())
	if s.dhcp.State() == dhcpv4.StateClosed {
		return 0, nil // No lease to release.
	}
	s.dhcpReqAt = leaseStart // Close ends any extension: the lease counts from its own request again.
	xid, err = s.registerDHCPv4Server(s.dhcp.XID())
	if err != nil {
		s.dhcp.Abort() // Would never be sent.
	}
	return xid, err
}

// registerDHCPv4Server registers the DHCP client for exchange xid with the server that granted the lease.
func (s *StackAsync) registerDHCPv4Server(xid uint32) (uint32, error) {
	server, _ := s.dhcp.ServerAddr()
	mac, err := s.arpt.hwDynamicResolve(server, &s.arp) // Nil for servers off subnet: sent to gateway.
	if err != nil {
		return 0, err
	}
	return s.registerDHCPv4(xid, mac)
}

// registerDHCPv4 registers the DHCP client for exchange xid, which sends to mac and may receive broadcasts.
// The registration ends with the exchange.
func (s *StackAsync) registerDHCPv4(xid uint32, mac []byte) (uint32, error) {
	s.dhcpUDP.SetStackNode(&s.dhcp, nil, dhcpv4.DefaultServerPort)
	err := s.udps.RegisterBroadcast(&s.dhcpUDP, mac)
	if err != nil {
		return 0, err
	}
	return xid, nil
}

// DHCPv4Peek returns the state of exchange xid: [dhcpv4.StateBound] on success and [dhcpv4.StateClosed]
// if refused by server. ok is false if aborted or superseded by another exchange.
func (s *StackAsync) DHCPv4Peek(xid uint32) (state dhcpv4.ClientState, ok bool) {
	s.mu.Lock()
	state, ok = s.dhcp.Peek(xid)
	s.mu.Unlock()
	return state, ok
}

// dhcpv4RetransmitExchange sends the unanswered message of exchange xid again, for use after a timeout. No effect if there is none
// or while renewing or rebinding. ok is false if aborted or superseded by another exchange.
func (s *StackAsync) dhcpv4RetransmitExchange(xid uint32) (ok bool) {
	s.mu.Lock()
	ok = s.dhcpv4Retransmit(xid, s.mono.Nanotime())
	s.mu.Unlock()
	return ok
}

func (s *StackAsync) dhcpv4Retransmit(xid uint32, now int64) (ok bool) {
	ok = s.dhcp.Retransmit(xid)
	state := s.dhcp.State()
	if ok && !state.HasIP() {
		s.dhcpSentAt = now
		if state != dhcpv4.StateRequesting {
			s.dhcpReqAt = now // The REQUEST is yet to be sent.
		}
	}
	return ok
}

// DHCPv4Lease writes the DHCPv4 lease to dst, see [dhcpv4.Client.Lease], and returns when it was requested, from which
// its times count, see RFC 2131 section 4.4.1. start changes each time the lease is extended and is in nanoseconds of the
// stack clock, see [StackConfig.Nanotime]. Errors without a lease, writing the zero Lease. See [StackAsync.AssimilateDHCPv4]
// to apply it, also after DHCPv4Maintain extends it: an extended lease may carry other parameters.
// See [dhcpv4.LeaseNext] for when to extend it and [StackAsync.DHCPv4Maintain] to do so.
func (s *StackAsync) DHCPv4Lease(dst *dhcpv4.Lease) (start int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dhcp.Lease(dst) {
		return 0, errDHCPNoLease
	}
	return s.dhcpv4StateStart(), nil
}

// DHCPv4Abort ends any ongoing exchange and drops the lease without notifying the server, see [StackAsync.DHCPv4Close].
// The stack keeps its address.
func (s *StackAsync) DHCPv4Abort() {
	s.mu.Lock()
	s.dhcp.Abort()
	s.mu.Unlock()
}

// dhcpv4AbortExchange aborts exchange xid unless it was superseded.
func (s *StackAsync) dhcpv4AbortExchange(xid uint32) {
	s.mu.Lock()
	if _, ok := s.dhcp.Peek(xid); ok {
		s.dhcp.Abort()
	}
	s.mu.Unlock()
}

func (s *StackAsync) StartNTP(addr netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ntp.Reset(s.sysprec, time.Now)

	*(*[4]byte)(s.addrBuf[:4]) = addr.As4()
	s.ntpUDP.SetStackNode(&s.ntp, s.addrBuf[:4], ntp.ServerPort)
	err := s.udps.RegisterMACFiltered(&s.ntpUDP, nil)
	return err
}

// ResultNTPOffset returns the result of the NTP protocol such that the following code returns the corrected time.
// If the bool is false then the NTP has not yet completed.
//
//	nowCorrected := time.Now().Add(resultNTP)
func (s *StackAsync) ResultNTPOffset() (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ntp.Offset(), s.ntp.IsDone()
}

func (s *StackAsync) StartResolveHardwareAddress6(ip netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ip.Is4() {
		return lneto.ErrUnsupported
	}
	addr := ip.As4()
	return s.arp.StartQuery(addr[:], false)
}

// ResultResolveHardwareAddress6
func (s *StackAsync) ResultResolveHardwareAddress6(ip netip.Addr) (hw [6]byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ip.Is4() {
		return hw, lneto.ErrUnsupported
	}
	addr := ip.As4()
	hwslice, err := s.arp.CacheLookup(addr[:])
	if err != nil {
		return hw, err
	} else if len(hwslice) != 6 {
		panic("unreachable slice hw length")
	}
	return [6]byte(hwslice), nil
}

// DiscardResolveHardwareAddress6 discards a pending ARP query for the given IP address.
func (s *StackAsync) DiscardResolveHardwareAddress6(ip netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ip.Is4() {
		return lneto.ErrUnsupported
	}
	addr := ip.As4()
	return s.arp.CacheRemove(addr[:])
}

func (s *StackAsync) SetAcceptMulticast4(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setAcceptMulticast4(enabled)
}

func (s *StackAsync) setAcceptMulticast4(enabled bool) {
	s.link.SetAcceptMulticast(enabled)
	s.ip4.SetAcceptMulticast4(enabled)
}

type Statistics struct {
	// Total amount of bytes sent over encapsulate.
	TotalSent uint64
	// Total amount of bytes received over demux.
	TotalReceived uint64
}

func (s *StackAsync) ReadStatistics(stats *Statistics) {
	s.mu.Lock()
	*stats = s.stats
	s.mu.Unlock()
}

// AssimilateDHCPv4 sets the stack's following parameters from lease, see [StackAsync.DHCPv4Lease]:
//   - IPv4 address.
//   - DNS server, kept if lease has none: the last one set, initially that of [StackConfig.DNSServer].
//   - Subnet: hosts outside it are reached through the gateway.
//
// The zero Lease clears address and subnet. The gateway hardware address is set apart, see [StackAsync.SetGatewayHardwareAddr].
// See [dhcpv4.LeaseConfig] for a hard-coded lease.
func (stack *StackAsync) AssimilateDHCPv4(lease *dhcpv4.Lease) error {
	stack.mu.Lock()
	defer stack.mu.Unlock()
	addr := lease.Addr()
	err := stack.setIPAddr4(addr.Addr())
	if err != nil {
		return err
	}
	stack.arpt.subnet4 = addr
	if lease.NumDNSServers() > 0 {
		stack.dnssv = netip.AddrFrom4(lease.DNSServer(0))
	}
	return nil
}

// Debug prints debugging and heap information.
//
// The heap allocation probe runs unconditionally; only the log line is gated on
// the configured Logger's level. Building the slog.Attr list allocates, so the
// gate must come first or the allocation happens even when nothing is logged.
func (s *StackAsync) Debug(msg string) {
	internal.LogAllocs(msg)
	if !internal.LogEnabled(s.log.Slog(), slog.LevelDebug) {
		return
	}
	internal.LogAttrsAndAllocs(msg, s.log.Slog(), slog.LevelDebug, "stackasync",
		slog.String("umsg", msg),
		slog.Uint64("sent", s.stats.TotalSent),
		slog.Uint64("recv", s.stats.TotalReceived),
	)
}

// DebugErr prints debugging and heap information with [slog.LevelError] level. See [StackAsync.Debug] on gating.
func (s *StackAsync) DebugErr(msg, err string) {
	internal.LogAllocs(msg)
	if !internal.LogEnabled(s.log.Slog(), slog.LevelError) {
		return
	}
	internal.LogAttrsAndAllocs(msg, s.log.Slog(), slog.LevelError, "stackasync",
		slog.String("umsg", msg),
		slog.String("err", err),
		slog.Uint64("sent", s.stats.TotalSent),
		slog.Uint64("recv", s.stats.TotalReceived),
	)
}

// LogAllocs is an lneto-tracked allocation logger. If there was an allocation between this call and a previous call
// to LogAllocs it will be printed. This is called globally by StackAsync.Debug methods and by all logging calls in lneto
// when build tag debugheaplog is set.
func LogAllocs(msg string) {
	internal.LogAllocs(msg)
}
