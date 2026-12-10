package xnet

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

// Socket types
const (
	sockSTREAM = 0x1
	sockDGRAM  = 0x2

	defaultDialTimeout    = 2 * time.Second
	defaultTCPDialRetries = 1
)

type StackGoConfig struct {
	// TCPPool lends conns to every TCP listener and dial of [StackGo]. nil makes TCP sockets unsupported.
	// See [StackAsync.NewTCPPool]. If you need separate pools for different applications consider creating
	// a [StackGo] for each application with its own specialized [tcp.Pool] implementation or configuration.
	TCPPool tcp.Pool
	// UDPPool lends conns to every UDP socket of [StackGo]. nil makes UDP sockets unsupported. See [StackAsync.NewUDPPool].
	UDPPool udp.Pool
	// DialTimeout bounds a TCP dial and waiting for an exhausted pool to lend a conn.
	DialTimeout    time.Duration
	TCPDialRetries int
}

// StackGo returns a [StackGo] based on the receiver's backend with own TCP pool.
func (s *StackAsync) StackGo(stackProtoBackoff lneto.BackoffStrategy, cfg StackGoConfig) StackGo {
	if stackProtoBackoff == nil {
		panic("nil backoff to StackGo")
	}
	return s.StackBlocking(stackProtoBackoff).StackGo(cfg)
}

func (s StackBlocking) StackGo(cfg StackGoConfig) StackGo {
	if cfg.TCPDialRetries <= 0 {
		cfg.TCPDialRetries = defaultTCPDialRetries
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	sg := StackGo{
		blk:            s,
		tcppool:        cfg.TCPPool,
		udppool:        cfg.UDPPool,
		dialTimeout:    cfg.DialTimeout,
		tcpDialRetries: cfg.TCPDialRetries,
	}
	return sg
}

type StackGo struct {
	blk            StackBlocking
	tcppool        tcp.Pool
	udppool        udp.Pool
	dialTimeout    time.Duration
	tcpDialRetries int
}

// retryExhausted calls get while it fails with [lneto.ErrExhausted], backing off until ctx is done or the dial timeout.
func (s StackGo) retryExhausted(ctx context.Context, get func() error) error {
	deadline := s.blk.deadlineTO(s.dialTimeout)
	var backoffs uint
	for {
		err := get()
		if !errors.Is(err, lneto.ErrExhausted) {
			return err
		} else if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		} else if s.blk.checkDeadline(deadline) != nil {
			return err
		}
		s.blk.backoff(backoffs)
		backoffs++
	}
}

// getDialTCP lends a conn to dial remote from local. See [StackGo.retryExhausted].
func (s StackGo) getDialTCP(ctx context.Context, local, remote netip.AddrPort) (conn *tcp.Conn, userData any, err error) {
	err = s.retryExhausted(ctx, func() (err error) {
		conn, userData, err = s.tcppool.GetTCP(local, remote, true)
		return err
	})
	return conn, userData, err
}

// getUDP lends a conn for local and remote. See [StackGo.retryExhausted].
func (s StackGo) getUDP(ctx context.Context, local, remote netip.AddrPort) (conn *udp.Conn, userData any, err error) {
	err = s.retryExhausted(ctx, func() (err error) {
		conn, userData, err = s.udppool.GetUDP(local, remote)
		return err
	})
	return conn, userData, err
}

func (s StackGo) Socket(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (c any, err error) {
	switch family {
	case syscall.AF_INET:
	case syscall.AF_INET6:
		if !s.blk.async.IsIPv6Enabled() {
			return nil, errors.ErrUnsupported
		}
	default:
		return nil, lneto.ErrUnsupported
	}
	var local, remote netip.AddrPort
	if laddr != nil {
		local, err = parseNetAddr(laddr)
		if err != nil {
			return nil, err
		}
	}
	if raddr != nil {
		remote, err = parseNetAddr(raddr)
		if err != nil {
			return nil, err
		}
	}
	return s.SocketNetip(ctx, network, family, sotype, local, remote)
}

func (s StackGo) SocketNetip(ctx context.Context, network string, family, sotype int, laddr, raddr netip.AddrPort) (c any, err error) {
	var isV6 bool
	switch family {
	case syscall.AF_INET:
	case syscall.AF_INET6:
		if !s.blk.async.IsIPv6Enabled() {
			return nil, errors.ErrUnsupported
		}
		isV6 = true
	default:
		return nil, lneto.ErrUnsupported
	}
	// A dial targets a specified (non-unspecified) remote; a listen does not.
	isDial := raddr.IsValid() && !raddr.Addr().IsUnspecified()
	if laddr.Port() == 0 {
		// Auto-assign an ephemeral port for both outbound dials and for listeners
		// that did not request a fixed port. Sequential, not random: see
		// [StackAsync.ephemeralPort] for why random selection breaks dial churn.
		laddr = netip.AddrPortFrom(laddr.Addr(), s.blk.async.ephemeralPort())
	}
	if laddr.Addr().IsUnspecified() {
		// Fill in the stack's configured address for the requested family.
		if isV6 {
			laddr = netip.AddrPortFrom(netip.AddrFrom16(s.blk.async.Addr6()), laddr.Port())
		} else {
			laddr = netip.AddrPortFrom(netip.AddrFrom4(s.blk.async.ip4.Addr4()), laddr.Port())
		}
	}
	switch network {
	case "udp", "udp4", "udp6":
		if sotype != sockDGRAM || s.udppool == nil {
			return nil, lneto.ErrUnsupported
		}
		if !isDial {
			raddr = netip.AddrPort{} // LISTEN UDP: unconnected, receives from any peer.
		}
		conn, userData, err := s.getUDP(ctx, laddr, raddr)
		if err != nil {
			return nil, err
		}
		if isDial {
			err = s.blk.async.DialUDP(conn, laddr.Port(), raddr)
		} else if err = conn.Open(laddr, raddr); err == nil {
			if isV6 {
				err = s.blk.async.RegisterListenerUDP6(conn)
			} else {
				err = s.blk.async.RegisterListenerUDP(conn)
			}
		}
		if err != nil {
			conn.Abort()
			s.udppool.PutUDP(conn)
			return nil, err
		}
		// Take handle before PutUDP: pool lends conn again once user closed it and its datagrams were sent.
		uc := udpconn{ConnHandle: conn.HandleWith(userData), laddr: net.UDPAddrFromAddrPort(laddr)}
		s.udppool.PutUDP(conn)
		if isDial {
			uc.raddr = net.UDPAddrFromAddrPort(raddr)
		}
		return uc, nil
	case "tcp", "tcp4", "tcp6":
		if sotype != sockSTREAM || s.tcppool == nil {
			return nil, lneto.ErrUnsupported
		}

		if isDial {
			// DIAL TCP: active connection a.k.a TCP Client branch.
			conn, userData, err := s.getDialTCP(ctx, laddr, raddr)
			if err != nil {
				return nil, err
			}
			err = s.blk.StackRetrying().DoDialTCP(ctx, conn, laddr.Port(), raddr, s.dialTimeout, s.tcpDialRetries)
			// Take handle before PutTCP: once returned, pool may lend conn to another dial.
			handle := conn.HandleWith(userData)
			// Return conn on success and failure: pool lends it again once user closed it and it ended.
			s.tcppool.PutTCP(conn)
			if err != nil {
				return nil, err // DoDialTCP aborted conn: recyclable right away.
			}
			// Handshake done; peer may already have closed, leaving data to read.
			return tcpconn{ConnHandle: handle, localAddr: net.TCPAddrFromAddrPort(laddr)}, nil
		} else {
			// LISTEN TCP: passive connection. fulfills net.Listener interface.
			var l tcplistener
			l.localAddr = net.TCPAddrFromAddrPort(laddr)
			l.sleep = s.blk._backoff
			err = l.l.Reset(laddr.Port(), s.tcppool, s.blk.async.ListenerISS())
			if err != nil {
				return nil, err
			}
			if isV6 {
				err = s.blk.async.RegisterListenerTCP6(&l.l)
			} else {
				err = s.blk.async.RegisterListenerTCP(&l.l)
			}
			if err != nil {
				return nil, err
			}
			return &l, nil
		}
	}
	return nil, lneto.ErrUnsupported
}

// udpconn adapts a [udp.ConnHandle] to [net.Conn] and [net.PacketConn]. raddr is nil if unconnected.
type udpconn struct {
	udp.ConnHandle
	laddr *net.UDPAddr
	raddr *net.UDPAddr
}

var (
	_ net.Conn       = udpconn{}
	_ net.PacketConn = udpconn{}
)

func (c udpconn) LnetoConn() udp.ConnHandle { return c.ConnHandle }

func (c udpconn) LocalAddr() net.Addr { return c.laddr }

func (c udpconn) RemoteAddr() net.Addr {
	if c.raddr == nil {
		return nil // Avoid non-nil interface holding nil pointer.
	}
	return c.raddr
}

func (c udpconn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.ConnHandle.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	// Fresh address per datagram: callers may keep it to reply after later reads.
	return n, net.UDPAddrFromAddrPort(ap), nil
}

// WriteTo sends to addr. Fails with [lneto.ErrMismatch] if conn was dialed to another address.
func (c udpconn) WriteTo(p []byte, addr net.Addr) (int, error) {
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok || uaddr == nil || uaddr.Port <= 0 || uaddr.Port > math.MaxUint16 {
		return 0, lneto.ErrInvalidAddr
	}
	ip, ok := netip.AddrFromSlice(uaddr.IP)
	if !ok {
		return 0, lneto.ErrInvalidAddr
	}
	// net.IP holds IPv4 in 16 byte form: unmap so it is sent over IPv4.
	return c.ConnHandle.WriteTo(p, netip.AddrPortFrom(ip.Unmap(), uint16(uaddr.Port)))
}

// tcplistener adapts [tcp.Listener] to [net.Listener].
type tcplistener struct {
	l         tcp.Listener
	sleep     lneto.BackoffStrategy
	localAddr net.Addr
}

var _ net.Listener = (*tcplistener)(nil)

func (l *tcplistener) LnetoListener() *tcp.Listener {
	return &l.l
}
func (l *tcplistener) Addr() net.Addr {
	return l.localAddr
}

func (l *tcplistener) Shutdown() { l.Close() }

// Accept blocks until the next connection is accepted and returned or until it is closed.
// It ignores [lneto.ErrExhausted] which cause dropped connections.
func (l *tcplistener) Accept() (net.Conn, error) {
	var backoffs uint
	for {
		c, err := l.l.TryAccept()
		if err == nil {
			return tcpconn{
				ConnHandle: c,
				localAddr:  l.localAddr,
			}, nil
		} else if err != lneto.ErrExhausted {
			return nil, err // net.ErrClosed or failure.
		}
		backoff(l.sleep, backoffs)
		backoffs++
	}
}

func (l *tcplistener) Close() error { return l.l.Close() }

// tcpconn adapts a [tcp.ConnHandle] to [net.Conn]. Pinned keeps a tcpconn from
// operating on a pooled [tcp.Conn] after it is reused for another connection.
type tcpconn struct {
	tcp.ConnHandle
	localAddr net.Addr
}

var _ net.Conn = tcpconn{}

func (c tcpconn) LnetoConn() tcp.ConnHandle {
	return c.ConnHandle
}

func (c tcpconn) CloseWrite() error { return c.ConnHandle.Close() }

// Close shuts down both directions as [net.Conn] requires, so the pooled
// connection is released once it ends instead of awaiting the pool's timeout.
func (c tcpconn) Close() error {
	if err := c.ConnHandle.CloseRead(); err != nil {
		return err // Connection already released.
	}
	c.ConnHandle.Close() // Fails only if write side already closed, e.g. by CloseWrite.
	return nil
}

func (c tcpconn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c tcpconn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(c.ConnHandle.RemoteAddrPort())
}

// parseNetAddr converts a [net.Addr] to a [netip.AddrPort]. A nil or empty IP
// (e.g. ":22" from a listen address with no host) is treated as 0.0.0.0 so
// that SocketNetip's IPv4Unspecified check can then fill in the stack's
// configured address. Without this, netip.ParseAddrPort returns "no IP".
func parseNetAddr(addr net.Addr) (netip.AddrPort, error) {
	var ip net.IP
	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, port = a.IP, a.Port
	case *net.UDPAddr:
		ip, port = a.IP, a.Port
	default:
		return netip.AddrPort{}, lneto.ErrUnsupported
	}
	if len(ip) == 0 {
		ip = net.IP{0, 0, 0, 0}
	}
	nip, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, lneto.ErrInvalidAddr
	}
	return netip.AddrPortFrom(nip.Unmap(), uint16(port)), nil
}
