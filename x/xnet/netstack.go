package xnet

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
	"github.com/soypat/lneto/x/netdev"
)

// Netstack is a more modern outward facing API wrapper on StackAsync.
type Netstack struct {
	stack StackAsync
	// gstack and tlsgo reference stack above: gstack serves plain sockets, tlsgo [Netstack.DialTLS].
	gstack    StackGo
	tlsgo     StackGo
	awaitDHCP bool
}

var _ netdev.Stack = (*Netstack)(nil)

// NetstackConfig used to configure [Netstack].
type NetstackConfig struct {
	StackConfig  StackConfig
	BackoffStack lneto.BackoffStrategy
	// TCPPoolConfig configures the [TCPPool] of plain TCP listeners and dials.
	// Zero PoolSize makes TCP sockets unsupported.
	TCPPoolConfig TCPPoolConfig
	// UDPPoolConfig configures the [UDPPool] of UDP listeners and dials.
	// Zero PoolSize makes UDP sockets unsupported.
	UDPPoolConfig  UDPPoolConfig
	TCPDialTimeout time.Duration
	TCPDialRetries int
	// TLSDialer secures [Netstack.DialTLS] conns, drawn from their own pool configured by TLSPoolConfig
	// whose RxBufSize must fit a full TLS record. nil, with zero TLSPoolConfig, makes TLS unsupported.
	TLSDialer     TLSDialer
	TLSPoolConfig TCPPoolConfig
}

// Configure configures this Stack with the argument mac, ip and gateway addresses.
// The Stack must resolve the gateway hardware address if set.
func (netstack *Netstack) Reset(cfg NetstackConfig) error {
	if (cfg.TLSDialer == nil) != (cfg.TLSPoolConfig.PoolSize == 0) {
		return lneto.ErrInvalidConfig // TLS needs both its dialer and its pool.
	}
	err := netstack.stack.Reset(cfg.StackConfig)
	if err != nil {
		return err
	}
	pool, err := netstack.newPool(cfg.TCPPoolConfig)
	if err != nil {
		return err
	}
	tlspool, err := netstack.newPool(cfg.TLSPoolConfig)
	if err != nil {
		return err
	}
	upool, err := netstack.newUDPPool(cfg.UDPPoolConfig)
	if err != nil {
		return err
	}
	gocfg := StackGoConfig{
		TCPPool:        pool,
		UDPPool:        upool,
		TCPDialTimeout: cfg.TCPDialTimeout,
		TCPDialRetries: cfg.TCPDialRetries,
	}
	netstack.gstack = netstack.stack.StackGo(cfg.BackoffStack, gocfg)
	gocfg.TCPPool, gocfg.TLSDialer = tlspool, cfg.TLSDialer
	netstack.tlsgo = netstack.stack.StackGo(cfg.BackoffStack, gocfg)
	return nil
}

// newPool returns a [TCPPool] timed by the reset stack, nil for zero PoolSize.
func (netstack *Netstack) newPool(cfg TCPPoolConfig) (tcp.Pool, error) {
	if cfg.PoolSize == 0 {
		return nil, nil
	}
	pool, err := netstack.stack.NewTCPPool(cfg)
	if err != nil {
		return nil, err // Untyped nil: a nil *TCPPool is a non-nil tcp.Pool.
	}
	return pool, nil
}

// newUDPPool returns a [UDPPool] timed by the reset stack, nil for zero PoolSize.
func (netstack *Netstack) newUDPPool(cfg UDPPoolConfig) (udp.Pool, error) {
	if cfg.PoolSize == 0 {
		return nil, nil
	}
	pool, err := netstack.stack.NewUDPPool(cfg)
	if err != nil {
		return nil, err // Untyped nil: a nil *UDPPool is a non-nil udp.Pool.
	}
	return pool, nil
}

// DialTLS is [StackGo.DialTLS] over the TLS pool. [lneto.ErrUnsupported] without a TLSDialer.
func (netstack *Netstack) DialTLS(ctx context.Context, laddr, raddr netip.AddrPort, host string, scratch []netip.Addr) (net.Conn, error) {
	return netstack.tlsgo.DialTLS(ctx, laddr, raddr, host, scratch)
}

func (netstack *Netstack) IPAddr4() [4]byte {
	return netstack.stack.Addr4()
}

func (netstack *Netstack) HardwareAddr() [6]byte {
	return netstack.stack.HardwareAddr()
}

// StackAsync returns the underlying [StackAsync] for setup that Netstack does not
// expose, such as registering a DHCP server or setting the gateway hardware address.
func (netstack *Netstack) StackAsync() *StackAsync {
	return &netstack.stack
}

// StackGo returns the [StackGo] built on the underlying stack during [Netstack.Reset].
func (netstack *Netstack) StackGo() *StackGo {
	return &netstack.gstack
}

// EnableICMP enables responding/sending ICMP echo frames.
func (netstack *Netstack) EnableICMP(enabled bool) error {
	return netstack.stack.EnableICMP(enabled)
}

// EnableDHCP performs a DHCPv4 request, writes the assigned address into the
// stack, and resolves the gateway hardware address via ARP. subnetBits is the prefix length of the assigned address.
func (netstack *Netstack) EnableDHCP(ctx context.Context, enabled bool, requestAddr netip.Addr) (assigned netip.Addr, routerGW netip.Addr, subnetBits int, err error) {
	var addr [4]byte
	if !enabled {
		netstack.stack.DHCPv4Abort()
		return netip.Addr{}, netip.Addr{}, 0, nil
	} else if requestAddr.Is4() {
		addr = requestAddr.As4()
	} else if requestAddr.IsValid() {
		return netip.Addr{}, netip.Addr{}, 0, lneto.ErrUnsupported
	}
	timeout := 4 * time.Second
	deadline, ok := ctx.Deadline()
	if ok {
		timeout = time.Until(deadline)
	}
	var lease dhcpv4.Lease
	err = netstack.gstack.blk.DoDHCPv4(ctx, &lease, DHCPv4Config{RequestedAddr: addr}, timeout)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, 0, err
	}
	assigned = netip.AddrFrom4(lease.Addr().Addr())
	subnetBits = int(lease.Addr().Bits())
	if router, ok := lease.RouterAddr(); ok {
		routerGW = netip.AddrFrom4(router)
	}
	// Write IP, subnet and DNS into the stack.
	if err = netstack.stack.AssimilateDHCPv4(&lease); err != nil {
		return assigned, routerGW, subnetBits, err
	}
	// Resolve gateway hardware address so egress packets are unicasted to the
	// router rather than broadcast. Failure is non-fatal.
	if routerGW.IsValid() {
		gwHW, gwErr := netstack.gstack.blk.DoResolveHardwareAddress6(routerGW, 2*time.Second)
		if gwErr == nil {
			netstack.stack.SetGatewayHardwareAddr(gwHW)
		}
	}
	return assigned, routerGW, subnetBits, nil
}

// Socket is a berkeley socket abstraction. Returns an [net.Listener] or [net.Conn] depending on laddr/raddr combination.
func (netstack *Netstack) Socket(ctx context.Context, network string, family, sotype int, laddr, raddr netip.AddrPort) (c any, err error) {
	return netstack.gstack.SocketNetip(ctx, network, family, sotype, laddr, raddr)
}

// EgressPackets instructs Stack to write outgoing packets into bufs and writing the sizes into sizes not including initial offset.
// offset can be used to tell the stack to start writing after an offset for each buffer.
func (netstack *Netstack) EgressPackets(bufs [][]byte, sizes []int, offset int) (err error) {
	var err0 error
	for i := range bufs {
		sizes[i], err0 = netstack.stack.EgressEthernet(bufs[i][offset:])
		if sizes[i] == 0 {
			return err
		} else if err0 != nil {
			err = err0
		}
	}
	return err
}

// IngressPackets is called on incoming packets so the Stack can direct packets to
// their respective node/connection and update internal state.
// offset instructs the Stack to start reading packets at an offset.
func (netstack *Netstack) IngressPackets(bufs [][]byte, offset int) (err error) {
	for _, buf := range bufs {
		err0 := netstack.stack.IngressEthernet(buf[offset:])
		if err0 != nil {
			err = err0
		}
	}
	return err
}
