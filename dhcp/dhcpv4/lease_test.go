package dhcpv4

import (
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
)

// leaseView is all a user can observe of a [Lease] but its server lists, see [sameServers].
type leaseView struct {
	addr                 ipv4.Prefix
	server, router       [4]byte
	hasServer, hasRouter bool
	t1, t2, lease        uint32
}

func viewLease(l *Lease) (v leaseView) {
	v.addr = l.Addr()
	v.server, v.hasServer = l.ServerAddr()
	v.router, v.hasRouter = l.RouterAddr()
	v.t1, v.t2, v.lease = l.RenewalSeconds(), l.RebindingSeconds(), l.IPLeaseSeconds()
	return v
}

// sameServers reports whether l lists the DNS and NTP servers dns and ntp, in order.
func sameServers(l *Lease, dns, ntp [][4]byte) bool {
	if !slices.Equal(l.AppendDNSServers(nil), dns) || !slices.Equal(l.AppendNTPServers(nil), ntp) ||
		l.NumDNSServers() != len(dns) || l.NumNTPServers() != len(ntp) {
		return false
	}
	for i := range dns {
		if l.DNSServer(i) != dns[i] {
			return false
		}
	}
	for i := range ntp {
		if l.NTPServer(i) != ntp[i] {
			return false
		}
	}
	return true
}

func n4(n int, first byte) (s [][4]byte) {
	for i := range n {
		s = append(s, [4]byte{9, 9, 9, first + byte(i)})
	}
	return s
}

func TestLeaseConfig(t *testing.T) {
	const hour = 3600
	p24, p32 := ipv4.PrefixFrom(testLeaseAddr, 24), ipv4.PrefixFrom(testLeaseAddr, 32)
	offLink := [4]byte{10, 0, 0, 1}
	tests := []struct {
		name    string
		lc      LeaseConfig
		addr    [4]byte
		want    leaseView // Unchecked on error: the zero Lease is wanted.
		wantDNS [][4]byte
		wantNTP [][4]byte
		wantErr error
	}{
		{name: "minimal", lc: LeaseConfig{SubnetBits: 32, LeaseSeconds: hour}, addr: testLeaseAddr,
			want: leaseView{addr: p32, t1: 1800, t2: 3150, lease: hour}},
		{name: "full", addr: testLeaseAddr, lc: LeaseConfig{SubnetBits: 24, Router: testServer1,
			DNS: [][4]byte{{8, 8, 8, 8}, testServer2}, NTP: [][4]byte{testServer2}, LeaseSeconds: 7200, RenewalSeconds: 1000, RebindingSeconds: 5000},
			want:    leaseView{addr: p24, router: testServer1, hasRouter: true, t1: 1000, t2: 5000, lease: 7200},
			wantDNS: [][4]byte{{8, 8, 8, 8}, testServer2}, wantNTP: [][4]byte{testServer2}},
		{name: "never expires", lc: LeaseConfig{SubnetBits: 32, LeaseSeconds: math.MaxUint32}, addr: testLeaseAddr,
			want: leaseView{addr: p32, t1: math.MaxUint32 / 2, t2: 0xe000_0000, lease: math.MaxUint32}},
		{name: "router is addr", lc: LeaseConfig{SubnetBits: 24, Router: testLeaseAddr, LeaseSeconds: hour}, addr: testLeaseAddr,
			want: leaseView{addr: p24, router: testLeaseAddr, hasRouter: true, t1: 1800, t2: 3150, lease: hour}},
		{name: "host route through off-link router", lc: LeaseConfig{SubnetBits: 32, Router: offLink, LeaseSeconds: hour}, addr: testLeaseAddr,
			want: leaseView{addr: p32, router: offLink, hasRouter: true, t1: 1800, t2: 3150, lease: hour}},
		{name: "/31 has no network address", lc: LeaseConfig{SubnetBits: 31, LeaseSeconds: hour}, addr: testLeaseAddr,
			want: leaseView{addr: ipv4.PrefixFrom(testLeaseAddr, 31), t1: 1800, t2: 3150, lease: hour}},
		{name: "most servers", lc: LeaseConfig{SubnetBits: 32, DNS: n4(4, 1), NTP: n4(4, 11), LeaseSeconds: hour}, addr: testLeaseAddr,
			want:    leaseView{addr: p32, t1: 1800, t2: 3150, lease: hour},
			wantDNS: n4(4, 1), wantNTP: n4(4, 11)},

		{name: "zero addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, wantErr: lneto.ErrInvalidAddr},
		{name: "broadcast addr", lc: LeaseConfig{SubnetBits: 32, LeaseSeconds: hour}, addr: ipv4.BroadcastAddr(), wantErr: lneto.ErrInvalidAddr},
		{name: "multicast addr", lc: LeaseConfig{SubnetBits: 32, LeaseSeconds: hour}, addr: [4]byte{224, 0, 0, 1}, wantErr: lneto.ErrInvalidAddr},
		{name: "network addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, addr: [4]byte{192, 0, 2, 0}, wantErr: lneto.ErrInvalidAddr},
		{name: "subnet broadcast addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, addr: [4]byte{192, 0, 2, 255}, wantErr: lneto.ErrInvalidAddr},
		{name: "loopback addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, addr: [4]byte{127, 0, 0, 5}, wantErr: lneto.ErrInvalidAddr},
		{name: "this network addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, addr: [4]byte{0, 1, 2, 3}, wantErr: lneto.ErrInvalidAddr},
		{name: "reserved addr", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}, addr: [4]byte{240, 0, 0, 5}, wantErr: lneto.ErrInvalidAddr},
		{name: "router off subnet", lc: LeaseConfig{SubnetBits: 24, Router: offLink, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "multicast router", lc: LeaseConfig{SubnetBits: 32, Router: [4]byte{239, 1, 1, 1}, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "loopback router", lc: LeaseConfig{SubnetBits: 32, Router: [4]byte{127, 0, 0, 1}, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "loopback DNS", lc: LeaseConfig{SubnetBits: 32, DNS: [][4]byte{{127, 0, 0, 53}}, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "zero DNS", lc: LeaseConfig{SubnetBits: 32, DNS: [][4]byte{{8, 8, 8, 8}, {}}, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "broadcast NTP", lc: LeaseConfig{SubnetBits: 32, NTP: [][4]byte{ipv4.BroadcastAddr()}, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidAddr},
		{name: "too many DNS", lc: LeaseConfig{SubnetBits: 32, DNS: n4(5, 1), LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrBufferFull},
		{name: "too many NTP", lc: LeaseConfig{SubnetBits: 32, NTP: n4(5, 1), LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrBufferFull},
		{name: "no subnet", lc: LeaseConfig{LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
		{name: "subnet past 32 bits", lc: LeaseConfig{SubnetBits: 33, LeaseSeconds: hour}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
		{name: "no lease time", lc: LeaseConfig{SubnetBits: 24}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
		{name: "T1 after T2", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour, RenewalSeconds: 3000, RebindingSeconds: 2000}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
		{name: "T2 after lease", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour, RebindingSeconds: hour + 1}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
		{name: "T1 after default T2", lc: LeaseConfig{SubnetBits: 24, LeaseSeconds: hour, RenewalSeconds: 3500}, addr: testLeaseAddr, wantErr: lneto.ErrInvalidConfig},
	}
	ok := LeaseConfig{SubnetBits: 24, LeaseSeconds: hour}
	for _, tc := range tests {
		var l Lease // Holds a lease the row overwrites.
		if err := ok.Lease(&l, testServer1); err != nil {
			t.Fatal(err)
		}
		err := tc.lc.Lease(&l, tc.addr)
		if !errors.Is(err, tc.wantErr) || (err == nil) != (tc.wantErr == nil) {
			t.Errorf("%s: got error %v, want %v", tc.name, err, tc.wantErr)
			continue
		} else if err != nil {
			if l != (Lease{}) {
				t.Errorf("%s: failed build left lease %+v", tc.name, viewLease(&l))
			}
			continue
		}
		if got := viewLease(&l); got != tc.want {
			t.Errorf("%s: got\n%+v, want\n%+v", tc.name, got, tc.want)
		}
		if !sameServers(&l, tc.wantDNS, tc.wantNTP) {
			t.Errorf("%s: got DNS %v NTP %v, want %v and %v", tc.name, l.AppendDNSServers(nil), l.AppendNTPServers(nil), tc.wantDNS, tc.wantNTP)
		}
	}
}

// Servers are indexed only below their number.
func TestLease_ServerIndexOutOfRange(t *testing.T) {
	var l Lease
	lc := LeaseConfig{SubnetBits: 24, DNS: n4(1, 1), LeaseSeconds: 3600}
	if err := lc.Lease(&l, testLeaseAddr); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		index func(int) [4]byte
		i     int
	}{{"DNS", l.DNSServer, 1}, {"NTP", l.NTPServer, 0}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s server %d of %d: no panic", tc.name, tc.i, tc.i)
				}
			}()
			tc.index(tc.i)
		}()
	}
}
