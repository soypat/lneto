package xnet

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

// Socket types
const (
	sockSTREAM = 0x1
	sockDGRAM  = 0x2

	defaultTCPDialTimeout = 2 * time.Second
	defaultTCPDialRetries = 1
	defaultUDPQueueSize   = 4
)

// UDPConfig sizes buffers of UDP sockets created by [StackGo].
// Zero buffer sizes default to the stack MTU, zero QueueSize to a small default.
type UDPConfig struct {
	TxBufSize int
	RxBufSize int
	QueueSize int
	// NewBackoff returns the Read/Write backoff of each UDP socket. nil uses the stack backoff.
	NewBackoff func() lneto.BackoffStrategy
}

type StackGoConfig struct {
	// TCPPool lends conns to every TCP listener and dial of [StackGo]. nil makes TCP sockets unsupported.
	// See [StackAsync.NewTCPPool]. If you need separate pools for different applications consider creating
	// a [StackGo] for each application with its own specialized [tcp.Pool] implementation or configuration.
	TCPPool tcp.Pool
	// TLSDialer secures conns dialed by [StackGo.DialTLS]. nil makes TLS unsupported.
	// TCPPool's RxBufSize must fit what it reads in place, i.e. a full TLS record.
	TLSDialer      TLSDialer
	UDPConfig      UDPConfig
	TCPDialTimeout time.Duration
	TCPDialRetries int
}

// TLSDialer secures TCP conns dialed by [StackGo.DialTLS] as a TLS client, holding TLS configuration
// and memory as [tcp.Pool] holds TCP's. Must be safe for concurrent use.
type TLSDialer interface {
	// DialTLS completes a client handshake over conn, verifying the server as host: a DNS name, or empty
	// for conn's remote address. conn has LnetoConn() [tcp.ConnHandle], whose buffer it may read in place.
	// The returned conn owns conn and closes it on Close. On error the caller closes conn.
	DialTLS(ctx context.Context, conn net.Conn, host string) (net.Conn, error)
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
	if cfg.TCPDialTimeout <= 0 {
		cfg.TCPDialTimeout = defaultTCPDialTimeout
	}
	// A datagram never exceeds MTU so one MTU per direction fits any datagram.
	if cfg.UDPConfig.TxBufSize <= 0 {
		cfg.UDPConfig.TxBufSize = s.async.MTU()
	}
	if cfg.UDPConfig.RxBufSize <= 0 {
		cfg.UDPConfig.RxBufSize = s.async.MTU()
	}
	if cfg.UDPConfig.QueueSize <= 0 {
		cfg.UDPConfig.QueueSize = defaultUDPQueueSize
	}

	sg := StackGo{
		blk:            s,
		pool:           cfg.TCPPool,
		tls:            cfg.TLSDialer,
		udpcfg:         cfg.UDPConfig,
		tcpDialTimeout: cfg.TCPDialTimeout,
		tcpDialRetries: cfg.TCPDialRetries,
	}
	return sg
}

type StackGo struct {
	blk            StackBlocking
	pool           tcp.Pool
	tls            TLSDialer
	udpcfg         UDPConfig
	tcpDialTimeout time.Duration
	tcpDialRetries int
}

// DialTLS dials raddr from laddr as [StackGo.SocketNetip] does and secures the TCP conn with the
// configured [TLSDialer], which verifies the server as host: a DNS name, or empty to verify raddr.
// [lneto.ErrUnsupported] without one; an IP literal host is [lneto.ErrInvalidAddr]. A zero or
// unspecified raddr address, as TinyGo's net.DialTLS passes, is looked up from host into scratch,
// whose length bounds the answers dialed in turn. Each dial and the lookup take up to the dial
// timeout; ctx bounds the total.
func (s StackGo) DialTLS(ctx context.Context, laddr, raddr netip.AddrPort, host string, scratch []netip.Addr) (net.Conn, error) {
	if s.tls == nil {
		return nil, lneto.ErrUnsupported
	} else if raddr.Port() == 0 {
		return nil, lneto.ErrZeroDestination
	} else if isIPLiteralLike(host) {
		return nil, lneto.ErrInvalidAddr // RFC 6066 3: never SNI; the address goes in raddr.
	}
	given := [1]netip.Addr{raddr.Addr()}
	addrs := given[:]
	if !dialable(given[0]) {
		n, err := s.resolveTLS(host, scratch)
		if err != nil {
			return nil, err
		}
		addrs = scratch[:n]
	}
	conn, err := s.dialTCP(ctx, laddr, addrs, raddr.Port())
	if err != nil {
		return nil, err
	}
	tc, err := s.tls.DialTLS(ctx, conn, host)
	if err != nil {
		conn.Close() // TLSDialer may have closed it already: err is the one that matters.
		return nil, err
	}
	return tc, nil
}

// isIPLiteralLike reports host's last label is all digits, as in IPv4, or host holds ':', as in IPv6.
// No DNS host name does (RFC 3696 2).
func isIPLiteralLike(host string) bool {
	label := host[strings.LastIndexByte(host, '.')+1:]
	return strings.IndexByte(host, ':') >= 0 || label != "" && strings.TrimLeft(label, "0123456789") == ""
}

// resolveTLS looks host's DNS A records up into scratch within the dial timeout, keeping the first
// len(scratch) when there are more.
func (s StackGo) resolveTLS(host string, scratch []netip.Addr) (int, error) {
	if len(scratch) == 0 {
		return 0, lneto.ErrShortBuffer
	} else if host == "" {
		return 0, lneto.ErrInvalidAddr
	}
	// TODO: evaluate maybe rolling back dns.Name changes so that strings are used up and down the stack
	// This would mean the dns.Name is created on dns query start, and dns name validated on query start
	// I think there is a reason we did not go that way, likely lots of redundant work done on name.
	var name dns.Name
	if err := name.Parse(host); err != nil {
		return 0, err
	}
	n, err := s.blk.DoLookupIP(scratch, name, s.tcpDialTimeout)
	if err == lneto.ErrExhausted && n == len(scratch) {
		err = nil // More answers than scratch holds.
	}
	return n, err
}

// dialTCP dials port at each dialable addr in turn until one connects. Returns the first dial error.
func (s StackGo) dialTCP(ctx context.Context, laddr netip.AddrPort, addrs []netip.Addr, port uint16) (net.Conn, error) {
	var firstErr error
	for _, addr := range addrs {
		if !dialable(addr) {
			continue // i.e. DNS sinkhole answer.
		}
		family := syscall.AF_INET
		if !addr.Is4() {
			family = syscall.AF_INET6
		}
		c, err := s.SocketNetip(ctx, "tcp", family, sockSTREAM, laddr, netip.AddrPortFrom(addr, port))
		if err == nil {
			return c.(net.Conn), nil // Dialable raddr: SocketNetip dialed, never listened.
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		return nil, lneto.ErrInvalidAddr // No dialable address.
	}
	return nil, firstErr
}

// dialable reports addr makes SocketNetip dial rather than listen.
func dialable(addr netip.Addr) bool { return addr.IsValid() && !addr.IsUnspecified() }

func (s StackGo) udpBackoff() lneto.BackoffStrategy {
	if s.udpcfg.NewBackoff == nil {
		return s.blk._backoff
	}
	return s.udpcfg.NewBackoff()
}

// getDialTCP lends a conn to dial remote from local, backing off while the pool is exhausted until ctx is done or the dial timeout.
func (s StackGo) getDialTCP(ctx context.Context, local, remote netip.AddrPort) (*tcp.Conn, any, error) {
	deadline := s.blk.deadlineTO(s.tcpDialTimeout)
	var backoffs uint
	for {
		conn, userData, err := s.pool.GetTCP(local, remote, true)
		if !errors.Is(err, lneto.ErrExhausted) {
			return conn, userData, err
		} else if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		} else if s.blk.checkDeadline(deadline) != nil {
			return nil, nil, err
		}
		s.blk.backoff(backoffs)
		backoffs++
	}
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
		if sotype != sockDGRAM {
			return nil, lneto.ErrUnsupported
		}
		if !isDial {
			// LISTEN UDP: no fixed remote → PacketConn.
			var pc udppktconn
			err = pc.c.Configure(udp.PacketConnConfig{
				TxBuf:       make([]byte, s.udpcfg.TxBufSize),
				RxBuf:       make([]byte, s.udpcfg.RxBufSize),
				TxQueueSize: s.udpcfg.QueueSize,
				RxQueueSize: s.udpcfg.QueueSize,
				RWBackoff:   s.udpBackoff(),
			})
			if err != nil {
				return nil, err
			}
			err = pc.c.Open(laddr)
			if err != nil {
				return nil, err
			}
			pc.laddr = net.UDPAddr{IP: laddr.Addr().AsSlice(), Port: int(laddr.Port())}
			if isV6 {
				err = s.blk.async.RegisterListenerUDP6(&pc.c)
			} else {
				err = s.blk.async.RegisterListenerUDP4(&pc.c)
			}
			if err != nil {
				return nil, err
			}
			return &pc, nil
		}
		var conn udp.Conn
		err = conn.Configure(udp.ConnConfig{
			TxBuf:       make([]byte, s.udpcfg.TxBufSize),
			RxBuf:       make([]byte, s.udpcfg.RxBufSize),
			TxQueueSize: s.udpcfg.QueueSize,
			RxQueueSize: s.udpcfg.QueueSize,
			RWBackoff:   s.udpBackoff(),
			MTU:         uint16(s.blk.async.MTU()),
		})
		if err != nil {
			return nil, err
		}
		err = s.blk.async.DialUDP(&conn, laddr.Port(), raddr)
		if err != nil {
			return nil, err
		}
		uc := udpconn{
			Conn:      &conn,
			localAddr: net.UDPAddrFromAddrPort(laddr),
			raddr:     net.UDPAddrFromAddrPort(raddr),
		}
		return uc, nil
	case "tcp", "tcp4", "tcp6":
		if sotype != sockSTREAM || s.pool == nil {
			return nil, lneto.ErrUnsupported
		}

		if isDial {
			// DIAL TCP: active connection a.k.a TCP Client branch.
			conn, userData, err := s.getDialTCP(ctx, laddr, raddr)
			if err != nil {
				return nil, err
			}
			err = s.blk.StackRetrying().DoDialTCP(ctx, conn, laddr.Port(), raddr, s.tcpDialTimeout, s.tcpDialRetries)
			// Take handle before PutTCP: once returned, pool may lend conn to another dial.
			handle := conn.HandleWith(userData)
			// Return conn on success and failure: pool lends it again once user closed it and it ended.
			s.pool.PutTCP(conn)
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
			err = l.l.Reset(laddr.Port(), s.pool, s.blk.async.ListenerISS())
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

// udppktconn implements [net.PacketConn] for [udp.PacketConn].
type udppktconn struct {
	c     udp.PacketConn
	laddr net.UDPAddr
}

var _ net.PacketConn = (*udppktconn)(nil)

func (u *udppktconn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := u.c.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	// Fresh address per datagram: callers may keep it to reply after later reads.
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (u *udppktconn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	uaddr, ok := addr.(*net.UDPAddr)
	ip, ok2 := netip.AddrFromSlice(uaddr.IP)
	if !ok || !ok2 || uaddr.Port <= 0 || uaddr.Port > math.MaxUint16 {
		return 0, lneto.ErrInvalidAddr
	}
	ap := netip.AddrPortFrom(ip, uint16(uaddr.Port))
	return u.c.WriteTo(p, ap)
}

func (u *udppktconn) Close() error { return u.c.Close() }

func (u *udppktconn) LocalAddr() net.Addr { return &u.laddr }

func (u *udppktconn) SetDeadline(t time.Time) error      { return u.c.SetDeadline(t) }
func (u *udppktconn) SetReadDeadline(t time.Time) error  { return u.c.SetReadDeadline(t) }
func (u *udppktconn) SetWriteDeadline(t time.Time) error { return u.c.SetWriteDeadline(t) }
func (u *udppktconn) LnetoPacketConn() *udp.PacketConn   { return &u.c }

func (u *udppktconn) Read(b []byte) (int, error) { n, _, err := u.ReadFrom(b); return n, err }
func (u *udppktconn) Write(b []byte) (int, error) {
	return 0, errors.New("udp: Write requires WriteTo on a packet conn")
}
func (u *udppktconn) RemoteAddr() net.Addr { return nil }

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

type udpconn struct {
	*udp.Conn
	localAddr net.Addr
	raddr     net.Addr
}

var _ net.Conn = udpconn{}

func (c udpconn) LocalAddr() net.Addr  { return c.localAddr }
func (c udpconn) RemoteAddr() net.Addr { return c.raddr }
func (c udpconn) LnetoConn() *udp.Conn { return c.Conn }

func (c udpconn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(b)
	return n, c.raddr, err
}

func (c udpconn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(b) // connected UDP: always writes to dialed remote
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
