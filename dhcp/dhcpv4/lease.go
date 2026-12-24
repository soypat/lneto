package dhcpv4

import (
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
)

// LeaseConfig holds the parameters of a lease but its address: those a [Server] grants or a hard-coded configuration.
// See [LeaseConfig.Lease].
type LeaseConfig struct {
	// SubnetBits is the prefix length of the subnet holding the leased address, 1 to 32.
	// 32 is a host route: all other hosts are reached through Router.
	SubnetBits uint8
	// Router is the default route. Zero omits it.
	Router [4]byte
	// DNS servers in order of preference, at most 4.
	DNS [][4]byte
	// NTP servers in order of preference, at most 4.
	NTP [][4]byte
	// LeaseSeconds is the time from request to expiry. The maximum uint32 value means it never expires.
	LeaseSeconds uint32
	// RenewalSeconds and RebindingSeconds, T1 and T2, are the times from request to extend the lease.
	// Zero derives them from LeaseSeconds, see [LeaseTimes].
	RenewalSeconds, RebindingSeconds uint32
}

// Lease writes the lease of addr to dst. Errors, writing the zero Lease, if it would be unusable:
//   - [lneto.ErrInvalidAddr]: an address is zero, broadcast or multicast; addr is the network or broadcast address
//     of its subnet; Router is outside the subnet, which only a host route allows, or is its network or broadcast address.
//   - [lneto.ErrBufferFull]: more DNS or NTP servers than a Lease holds.
//   - [lneto.ErrInvalidConfig]: SubnetBits is not 1 to 32, LeaseSeconds is zero or T1 and T2 are not in order within the lease.
func (cfg *LeaseConfig) Lease(dst *Lease, addr [4]byte) error {
	*dst = Lease{}
	if err := cfg.validate(addr); err != nil {
		return err
	}
	dst.addr = ipv4.PrefixFrom(addr, cfg.SubnetBits)
	if cfg.Router != ([4]byte{}) {
		dst.router.set4(cfg.Router)
	}
	dst.ndns = uint8(copy(dst.dns[:], cfg.DNS))
	dst.nntp = uint8(copy(dst.ntps[:], cfg.NTP))
	dst.tRenew, dst.tRebind = LeaseTimes(cfg.RenewalSeconds, cfg.RebindingSeconds, cfg.LeaseSeconds)
	dst.tIPLease = cfg.LeaseSeconds
	return nil
}

func (cfg *LeaseConfig) validate(addr [4]byte) error {
	if cfg.SubnetBits == 0 || cfg.SubnetBits > 32 {
		return lneto.ErrInvalidConfig // A /0 would hold every host.
	}
	subnet := ipv4.PrefixFrom(addr, cfg.SubnetBits)
	hasRouter := cfg.Router != ([4]byte{})
	if !isHostAddr(addr) || !subnet.ContainsHost(addr) ||
		hasRouter && (!isHostAddr(cfg.Router) || cfg.SubnetBits < 32 && !subnet.ContainsHost(cfg.Router)) {
		return lneto.ErrInvalidAddr
	} else if len(cfg.DNS) > maxDNSServers || len(cfg.NTP) > maxNTPServers {
		return lneto.ErrBufferFull
	}
	for _, list := range [2][][4]byte{cfg.DNS, cfg.NTP} {
		for i := range list {
			if !isHostAddr(list[i]) {
				return lneto.ErrInvalidAddr
			}
		}
	}
	// Times LeaseTimes would replace are out of order or past the lease.
	t1, t2 := LeaseTimes(cfg.RenewalSeconds, cfg.RebindingSeconds, cfg.LeaseSeconds)
	if cfg.LeaseSeconds == 0 || cfg.RenewalSeconds != 0 && cfg.RenewalSeconds != t1 || cfg.RebindingSeconds != 0 && cfg.RebindingSeconds != t2 {
		return lneto.ErrInvalidConfig
	}
	return nil
}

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

// Lease is the configuration granted by a server's ACK, written by [Client.Lease] and read through its methods.
// The zero Lease holds nothing. Lists of servers are bounded: excess ones sent by the server are ignored.
// See [LeaseConfig] for a hard-coded one.
type Lease struct {
	addr      ipv4.Prefix // Bits are those of the subnet. In Client.lease the offered address until the ACK.
	server    addr4       // In Client.lease that of the chosen offer until the ACK.
	tRenew    uint32
	tRebind   uint32
	tIPLease  uint32
	router    addr4
	broadcast addr4
	gateway   addr4
	// soypat: I think hard-limiting dhcp DNS/NTP servers is well worth it, others do it:
	// Dynamic approach cost on 64/32bit systems:
	//  - [][4]byte -> 24B/12B overhead; 6 dynamic addresses cost 48/36B
	// static array approach:
	//  - [6][4]byte -> 24B on all systems, no forced heap alloc, no gc scan on Lease.
	dns        [maxDNSServers][4]byte
	ntps       [maxNTPServers][4]byte
	ndns, nntp uint8
}

// parse is a [Frame.ForEachOption] callback. A method since closures allocate on TinyGo.
func (lease *Lease) parse(_ int, opt OptNum, data []byte) error {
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
	case OptDNSServers:
		lease.ndns = setAddrs(lease.dns[:], data)
	case OptNTPServersAddresses:
		lease.nntp = setAddrs(lease.ntps[:], data)
	}
	return nil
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

// maskBits returns the prefix length of a contiguous subnet mask of 1 to 32 bits, zero for any other mask.
func maskBits(mask [4]byte) uint8 {
	hostMask := ^binary.BigEndian.Uint32(mask[:])
	if hostMask&(hostMask+1) != 0 {
		return 0
	}
	return uint8(bits.LeadingZeros32(hostMask)) // Zero for a /0.
}

// encodeOptions writes the options of the lease sent by a server to dst, which fits them, and returns their length.
func (lease *Lease) encodeOptions(dst []byte) (n int) {
	n += encodeAddr(dst[n:], OptServerIdentification, &lease.server)
	if lease.addr.IsValid() {
		var mask [4]byte
		binary.BigEndian.PutUint32(mask[:], ^uint32(0)<<(32-lease.addr.Bits()))
		m, _ := EncodeOption(dst[n:], OptSubnetMask, mask[:]...)
		n += m
	}
	n += encodeAddr(dst[n:], OptRouter, &lease.router) // After the subnet mask, see RFC 2132 section 3.3.
	n += encodeAddrs(dst[n:], OptDNSServers, lease.dns[:lease.ndns])
	n += encodeAddrs(dst[n:], OptNTPServersAddresses, lease.ntps[:lease.nntp])
	for _, opt := range [...]struct {
		num OptNum
		v   uint32
	}{{OptIPAddressLeaseTime, lease.tIPLease}, {OptRenewTimeValue, lease.tRenew}, {OptRebindingTimeValue, lease.tRebind}} {
		m, _ := EncodeOption32(dst[n:], opt.num, opt.v)
		n += m
	}
	return n
}

// encodeAddr writes option opt holding a to dst, nothing if a is not set, and returns its length.
func encodeAddr(dst []byte, opt OptNum, a *addr4) int {
	if !a.valid {
		return 0
	}
	n, _ := EncodeOption(dst, opt, a.addr[:]...)
	return n
}

// encodeAddrs writes option opt listing addrs to dst, nothing if there are none, and returns its length.
func encodeAddrs(dst []byte, opt OptNum, addrs [][4]byte) int {
	if len(addrs) == 0 {
		return 0
	}
	dst[0], dst[1] = byte(opt), byte(4*len(addrs))
	for i := range addrs {
		copy(dst[2+4*i:], addrs[i][:])
	}
	return 2 + 4*len(addrs)
}

// advertises reports whether the lease names addr as that of a server or router.
func (lease *Lease) advertises(addr [4]byte) bool {
	return lease.server.valid && lease.server.addr == addr || lease.router.valid && lease.router.addr == addr ||
		slices.Contains(lease.dns[:lease.ndns], addr) || slices.Contains(lease.ntps[:lease.nntp], addr)
}

// isHostAddr reports whether addr may be that of a single host: not zero, broadcast or multicast.
// Nor of this network, loopback or reserved, see RFC 1122 section 3.2.1.3. Same rule for leases sent and received.
func isHostAddr(addr [4]byte) bool {
	return addr[0] != 0 && addr[0] != 127 && addr[0] < 224 // From 224 on: multicast, reserved and broadcast.
}

// Addr returns the leased address with the prefix length of its subnet. Invalid for the zero Lease.
func (l *Lease) Addr() ipv4.Prefix { return l.addr }

// ServerAddr returns the identifier of the server which granted the lease.
func (l *Lease) ServerAddr() ([4]byte, bool) { return l.server.unpack() }

// BroadcastAddr returns the broadcast address of the subnet. Returns false if omitted by server.
func (l *Lease) BroadcastAddr() ([4]byte, bool) { return l.broadcast.unpack() }

// RouterAddr returns the preferred router of the subnet. Returns false if omitted by server.
func (l *Lease) RouterAddr() ([4]byte, bool) { return l.router.unpack() }

// GatewayAddr returns the [Frame.GIAddr] field sent with the lease. Returns false if zero. See [Lease.RouterAddr] for the default route.
func (l *Lease) GatewayAddr() ([4]byte, bool) { return l.gateway.unpack() }

// RebindingSeconds returns time from request to start rebinding as sent by server, zero if omitted. See [LeaseTimes].
func (l *Lease) RebindingSeconds() uint32 { return l.tRebind }

// RenewalSeconds returns time from request to start renewing as sent by server, zero if omitted. See [LeaseTimes].
func (l *Lease) RenewalSeconds() uint32 { return l.tRenew }

// IPLeaseSeconds returns time from request to lease expiry. The maximum uint32 value means it never expires.
func (l *Lease) IPLeaseSeconds() uint32 { return l.tIPLease }

// AppendDNSServers appends lease DNS servers to dst, in order of preference.
func (l *Lease) AppendDNSServers(dst [][4]byte) [][4]byte {
	return append(dst, l.dns[:l.ndns]...)
}

// AppendNTPServers appends lease NTP servers to dst, in order of preference.
func (l *Lease) AppendNTPServers(dst [][4]byte) [][4]byte {
	return append(dst, l.ntps[:l.nntp]...)
}

// NumDNSServers returns the number of servers appended by [Lease.AppendDNSServers].
func (l *Lease) NumDNSServers() int { return int(l.ndns) }

// NumNTPServers returns the number of servers appended by [Lease.AppendNTPServers].
func (l *Lease) NumNTPServers() int { return int(l.nntp) }

// DNSServer returns the i'th DNS server of lease. Ensure i<[Lease.NumDNSServers].
func (l *Lease) DNSServer(i int) [4]byte {
	if i >= int(l.ndns) {
		panic("DNSServer OOB")
	}
	return l.dns[i]
}

// NTPServer returns the i'th NTP server of lease. Ensure i<[Lease.NumNTPServers].
func (l *Lease) NTPServer(i int) [4]byte {
	if i >= int(l.nntp) {
		panic("NTPServer OOB")
	}
	return l.ntps[i]
}
