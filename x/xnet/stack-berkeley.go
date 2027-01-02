package xnet

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/soypat/lneto"
)

const (
	AF_INET     = 0x2
	AF_INET6    = 0xa
	SOCK_STREAM = 0x1
	SOCK_DGRAM  = 0x2

	// Made up, not a real IP protocol number. Creates a TLS socket, connected
	// through NewBerkeleyStack's dialTLS.
	_IPPROTO_TLS = 0xFE // TODO: is this a good idea?

	// tlsLookupAddrs bounds the addresses an IPPROTO_TLS Connect looks its host up to and dials in turn.
	tlsLookupAddrs = 2
)

// gosocket is the stack abstraction for the baremetal proposal.
// family must be syscall.AF_INET. Known networks: "tcp", "tcp4", "udp", "udp4".
// A nil remote address and defined local address means net.Listener is returned.
// if remote address defined then is active connection, returns a net.Conn.
type gosocket = func(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (c any, err error)

// tlsdial dials raddr from laddr, zero for any, and secures the conn as a TLS client verifying host.
// A raddr without address is looked up from host into scratch. See [StackGo.DialTLS].
type tlsdial = func(ctx context.Context, laddr, raddr netip.AddrPort, host string, scratch []netip.Addr) (net.Conn, error)

type socket[T any] struct {
	sockfd int
	sock   T
}

type pendingSocket struct {
	protocol  int
	boundAddr netip.AddrPort
}

// StackBerkeley is a wrapper type for a gostack function to provide typical Berkeley networking stack
// functionality from a Go-like API.
// The Berkeley calling convention depends on file-descriptors returned by the stack which
// the user must keep track of.
type StackBerkeley struct {
	mu       sync.Mutex
	nextFD   int
	addr     netip.Addr
	gosocket gosocket
	dialTLS  tlsdial

	pendingFDs   []socket[pendingSocket]
	tcpListeners []socket[net.Listener]
	conns        []socket[net.Conn]
}

// NewBerkeleyStack wraps the gostack with Berkeley-style calling convention. See [StackBerkeley].
// dialTLS, i.e. [StackGo.DialTLS], connects IPPROTO_TLS sockets; nil makes them unsupported.
func NewBerkeleyStack(stack gosocket, dialTLS tlsdial) *StackBerkeley {
	if stack == nil {
		panic("nil gostack")
	}
	return &StackBerkeley{
		gosocket: stack,
		dialTLS:  dialTLS,
		nextFD:   3, // 0, 1, 2 are stdout, stdin, stderr.
	}
}

// Bind associates sockfd with the given local address and port.
func (s *StackBerkeley) Bind(sockfd int, ip netip.AddrPort) error {
	s.mu.Lock()
	for i := range s.pendingFDs {
		if s.pendingFDs[i].sockfd == sockfd {
			if !ip.Addr().IsValid() && ip.Port() > 0 {
				// A port without an address means any address, as in net.Listen("tcp", ":80").
				ip = netip.AddrPortFrom(netip.IPv4Unspecified(), ip.Port())
			}
			s.pendingFDs[i].sock.boundAddr = ip
			s.mu.Unlock()
			return nil
		}
	}
	s.mu.Unlock()
	return fmt.Errorf("Bind: unknown sockfd %d", sockfd)
}

// SetSockOpt sets a socket option on sockfd. Currently unimplemented.
func (s *StackBerkeley) SetSockOpt(sockfd int, level int, opt int, value any) error {
	return nil
}

// Socket allocates a new socket and returns its file descriptor.
// domain must be AF_INET. stype must be SOCK_STREAM or SOCK_DGRAM.
// protocol must be IPPROTO_TCP, IPPROTO_UDP, or IPPROTO_TLS.
func (s *StackBerkeley) Socket(domain int, stype int, protocol int) (sockfd int, _ error) {
	if domain != AF_INET {
		return -1, fmt.Errorf("unsupported domain %d", domain)
	}
	s.mu.Lock()
	sockfd = s.newFD()
	s.pendingFDs = append(s.pendingFDs, socket[pendingSocket]{sockfd: sockfd, sock: pendingSocket{protocol: protocol}})
	s.mu.Unlock()
	return sockfd, nil
}

// Connect establishes an active connection to the given host and address.
// ip carries the numeric address and port; for IPPROTO_TLS a zero address, as TinyGo's
// net.DialTLS passes, is looked up from host by dialTLS. host is the expected peer identity for
// IPPROTO_TLS: a DNS name, or empty when the peer is identified by ip alone, in which
// case the leaf certificate must carry a matching iPAddress SAN and no server_name
// extension is sent (RFC 6066 3 forbids IP literals there). An IP literal host, as TinyGo's
// net.DialTLS passes, moves into ip.
// Promotes sockfd from pending to an active connection.
func (s *StackBerkeley) Connect(sockfd int, host string, ip netip.AddrPort) error {
	s.mu.Lock()
	pending := s.getPending(sockfd)
	s.mu.Unlock()
	if !pending.isvalid() {
		return fmt.Errorf("Connect: unknown sockfd %d", sockfd)
	}

	var laddr net.Addr
	var raddr net.Addr
	var network string
	var family, sotype int
	switch lneto.IPProto(pending.sock.protocol) {
	case _IPPROTO_TLS:
		if s.dialTLS == nil {
			return fmt.Errorf("Connect: IPPROTO_TLS: %w", lneto.ErrUnsupported)
		}
		var bound netip.AddrPort
		if pending.sock.boundAddr.IsValid() && pending.sock.boundAddr.Port() > 0 {
			bound = pending.sock.boundAddr
		}
		ip, host, err := parseHostLiteral(ip, host)
		if err != nil {
			return err
		}
		var scratch [tlsLookupAddrs]netip.Addr
		conn, err := s.dialTLS(context.Background(), bound, ip, host, scratch[:])
		if err != nil {
			return err
		}
		s.promote(sockfd, conn)
		return nil
	case lneto.IPProtoTCP:
		if pending.sock.boundAddr.IsValid() && pending.sock.boundAddr.Port() > 0 {
			laddr = &net.TCPAddr{IP: pending.sock.boundAddr.Addr().AsSlice(), Port: int(pending.sock.boundAddr.Port())}
		}
		raddr = &net.TCPAddr{IP: ip.Addr().AsSlice(), Port: int(ip.Port())}
		network = "tcp4"
		family = AF_INET
		sotype = SOCK_STREAM
	case lneto.IPProtoUDP:
		if pending.sock.boundAddr.IsValid() && pending.sock.boundAddr.Port() > 0 {
			laddr = &net.UDPAddr{IP: pending.sock.boundAddr.Addr().AsSlice(), Port: int(pending.sock.boundAddr.Port())}
		}
		raddr = &net.UDPAddr{IP: ip.Addr().AsSlice(), Port: int(ip.Port())}
		network = "udp4"
		family = AF_INET
		sotype = SOCK_DGRAM
	default:
		return fmt.Errorf("Connect: unsupported protocol %d", pending.sock.protocol)
	}
	c, err := s.gosocket(context.Background(), network, family, sotype, laddr, raddr)
	if err != nil {
		return err
	}
	conn, ok := c.(net.Conn)
	if !ok {
		return fmt.Errorf("Connect: stack returned non-Conn for protocol %d", pending.sock.protocol)
	}
	s.promote(sockfd, conn)
	return nil
}

// parseHostLiteral moves an IP literal host into ip and empties host.
// Malformed literal or literal mismatching non-zero ip returns [lneto.ErrInvalidAddr].
func parseHostLiteral(ip netip.AddrPort, host string) (netip.AddrPort, string, error) {
	if !isIPLiteralLike(host) {
		return ip, host, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || dialable(ip.Addr()) && ip.Addr() != addr {
		return ip, host, lneto.ErrInvalidAddr
	}
	return netip.AddrPortFrom(addr, ip.Port()), "", nil
}

// promote moves pending sockfd to the active conn.
func (s *StackBerkeley) promote(sockfd int, conn net.Conn) {
	s.mu.Lock()
	s.pendingFDs = deleteFD(s.pendingFDs, sockfd)
	s.conns = append(s.conns, socket[net.Conn]{sockfd: sockfd, sock: conn})
	s.mu.Unlock()
}

// Listen marks sockfd as passive, ready to accept incoming connections.
// backlog is the maximum length of the pending connection queue.
func (s *StackBerkeley) Listen(sockfd int, backlog int) error {
	s.mu.Lock()
	pending := s.getPending(sockfd)
	s.mu.Unlock()
	if !pending.isvalid() {
		return fmt.Errorf("Listen: unknown sockfd %d", sockfd)
	}

	var laddr net.Addr
	if pending.sock.boundAddr.IsValid() && pending.sock.boundAddr.Port() > 0 {
		laddr = &net.TCPAddr{IP: pending.sock.boundAddr.Addr().AsSlice(), Port: int(pending.sock.boundAddr.Port())}
	}
	c, err := s.gosocket(context.Background(), "tcp4", AF_INET, SOCK_STREAM, laddr, nil)
	if err != nil {
		return err
	}
	ln, ok := c.(net.Listener)
	if !ok {
		return fmt.Errorf("Listen: stack returned non-Listener")
	}
	s.mu.Lock()
	s.pendingFDs = deleteFD(s.pendingFDs, sockfd)
	s.tcpListeners = append(s.tcpListeners, socket[net.Listener]{sockfd: sockfd, sock: ln})
	s.mu.Unlock()
	return nil
}

// Accept blocks until an incoming connection arrives on sockfd.
// Returns a new file descriptor and the remote address of the peer.
func (s *StackBerkeley) Accept(sockfd int) (int, netip.AddrPort, error) {
	s.mu.Lock()
	ln := s.getListener(sockfd)
	s.mu.Unlock()
	if !ln.isvalid() {
		return -1, netip.AddrPort{}, fmt.Errorf("Accept: unknown sockfd %d", sockfd)
	}

	conn, err := ln.sock.Accept()
	if err != nil {
		return -1, netip.AddrPort{}, err
	}

	addrPort, err := remoteAddrPort(conn)
	if err != nil {
		_ = conn.Close() // Ignore error, more pertinent looking at other error.
		return -1, netip.AddrPort{}, err
	}

	s.mu.Lock()
	fd := s.newFD()
	s.conns = append(s.conns, socket[net.Conn]{sockfd: fd, sock: conn})
	s.mu.Unlock()
	return fd, addrPort, nil
}

// Send transmits buf on sockfd. deadline is a zero Time for no timeout.
// Returns the number of bytes written.
func (s *StackBerkeley) Send(sockfd int, buf []byte, flags int, deadline time.Time) (int, error) {
	s.mu.Lock()
	conn := s.getConn(sockfd)
	s.mu.Unlock()
	if !conn.isvalid() {
		return 0, fmt.Errorf("Send: unknown sockfd %d", sockfd)
	}
	// A zero deadline clears an earlier one, as net.Conn defines.
	conn.sock.SetWriteDeadline(deadline)
	return conn.sock.Write(buf)
}

// Recv reads from sockfd into buf. deadline is a zero Time for no timeout.
// Returns the number of bytes read.
func (s *StackBerkeley) Recv(sockfd int, buf []byte, flags int, deadline time.Time) (int, error) {
	s.mu.Lock()
	conn := s.getConn(sockfd)
	s.mu.Unlock()
	if !conn.isvalid() {
		return 0, fmt.Errorf("Recv: unknown sockfd %d", sockfd)
	}
	// A zero deadline clears an earlier one, as net.Conn defines.
	conn.sock.SetReadDeadline(deadline)
	return conn.sock.Read(buf)
}

// Close shuts down sockfd and releases its resources.
func (s *StackBerkeley) Close(sockfd int) error {
	// Do not lock on Close calls.
	s.mu.Lock()
	if conn := s.getConn(sockfd); conn.isvalid() {
		s.mu.Unlock()
		err := conn.sock.Close()
		s.mu.Lock()
		s.conns = deleteFD(s.conns, sockfd)
		s.mu.Unlock()
		return err
	}
	if ln := s.getListener(sockfd); ln.isvalid() {
		s.mu.Unlock()
		err := ln.sock.Close()
		s.mu.Lock()
		s.tcpListeners = deleteFD(s.tcpListeners, sockfd)
		s.mu.Unlock()
		return err
	}
	if s.getPending(sockfd).isvalid() {
		s.pendingFDs = deleteFD(s.pendingFDs, sockfd)
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return fmt.Errorf("Close: unknown sockfd %d", sockfd)
}

// remoteAddrPort returns conn's peer address. lneto conns give it from their [tcp.ConnHandle], others via RemoteAddr.
func remoteAddrPort(conn net.Conn) (netip.AddrPort, error) {
	if c, ok := conn.(interface{ RemoteAddrPort() netip.AddrPort }); ok {
		if ap := c.RemoteAddrPort(); ap.IsValid() {
			return ap, nil
		}
		return netip.AddrPort{}, net.ErrClosed // Connection ended before Accept returned.
	}
	return netip.ParseAddrPort(conn.RemoteAddr().String())
}

func (s *StackBerkeley) newFD() int {
	fd := s.nextFD
	s.nextFD++
	if s.nextFD < 2 || s.nextFD >= math.MaxInt {
		s.nextFD = 3
	}
	return fd
}

func (s *StackBerkeley) getConn(fd int) socket[net.Conn] {
	return getFD(s.conns, fd)
}
func (s *StackBerkeley) getListener(fd int) socket[net.Listener] { return getFD(s.tcpListeners, fd) }
func (s *StackBerkeley) getPending(fd int) socket[pendingSocket] { return getFD(s.pendingFDs, fd) }

func (s socket[T]) isvalid() bool {
	return s.sockfd > 2
}

// getFD finds a socket by fd in a slice, returns a pointer for in-place mutation or nil.
func getFD[T any](socks []socket[T], fd int) socket[T] {
	idx := slices.IndexFunc(socks, func(s socket[T]) bool { return s.sockfd == fd })
	if idx < 0 {
		return socket[T]{}
	}
	return socks[idx]
}

func deleteFD[T any](socks []socket[T], fd int) []socket[T] {
	return slices.DeleteFunc(socks, func(s socket[T]) bool { return s.sockfd == fd })
}
