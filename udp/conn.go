package udp

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
)

// lnetopacketconn is the lneto interpretation of
// [net.PacketConn], making use of better types.
type lnetopacketconn interface {
	ReadFrom(p []byte) (n int, addr netip.AddrPort, err error)
	WriteTo(p []byte, addr netip.AddrPort) (n int, err error)
	Close() error
	LocalAddr() netip.AddrPort
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

var (
	_ lneto.StackNode = (*Conn)(nil)
	_ lnetopacketconn = (*Conn)(nil)
	_ lnetopacketconn = ConnHandle{}
)

// Pool lends configured [Conn]s to sockets. Must be safe for concurrent use.
type Pool interface {
	// GetUDP lends an aborted, configured Conn for local and remote (zero remote is unconnected), owned by caller until PutUDP.
	// Must not block. Denied with [lneto.ErrExhausted] if a Conn may free up later; any other error is final.
	GetUDP(local, remote netip.AddrPort) (conn *Conn, userData any, err error)
	// PutUDP ends caller ownership of conn without changing its state. It is lent again once [Conn.IsRecyclable].
	PutUDP(conn *Conn)
}

// Conn is a goroutine-safe UDP socket with SOCK_DGRAM semantics. Opened with a remote it is connected
// and uses Read/Write, otherwise it receives from any peer and uses ReadFrom/WriteTo.
type Conn struct {
	mu       sync.Mutex
	h        Handler
	laddr    netip.Addr
	_backoff lneto.BackoffStrategy
	rdead    time.Time
	wdead    time.Time
}

// Configure sets buffers and queue sizes and aborts the connection.
func (conn *Conn) Configure(cfg Config) error {
	if cfg.RWBackoff == nil {
		return lneto.ErrMissingHALConfig
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.reset()
	err := conn.h.Configure(cfg)
	if err != nil {
		return err
	}
	conn._backoff = cfg.RWBackoff
	return nil
}

// Open opens conn on local. A valid remote connects conn. See [Handler.Open].
func (conn *Conn) Open(local, remote netip.AddrPort) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	err := conn.h.Open(local.Port(), remote)
	if err != nil {
		return err
	}
	conn.reset()
	conn.laddr = local.Addr()
	return nil
}

// Abort discards all connection state and ends its handles.
func (conn *Conn) Abort() {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.h.Abort()
	conn.reset()
}

// reset clears state outside of [Handler]. Must hold [Conn.mu].
func (conn *Conn) reset() {
	conn.laddr = netip.Addr{}
	conn.rdead = time.Time{}
	conn.wdead = time.Time{}
}

// Close stops writes and reception. Queued datagrams are still sent, Read drains received ones then returns [net.ErrClosed].
func (conn *Conn) Close() error { return conn.close(conn.currentHandle()) }

func (conn *Conn) close(handle uint32) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.isOpen(handle) {
		return net.ErrClosed
	}
	conn.h.Close()
	return nil
}

// IsOpen reports whether conn is open and not closed.
func (conn *Conn) IsOpen() bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.IsOpen()
}

// IsRecyclable reports whether conn was aborted, or closed and done transmitting. See [Pool].
func (conn *Conn) IsRecyclable() bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.IsRecyclable()
}

// Read dequeues one datagram into b, discarding what does not fit.
func (conn *Conn) Read(b []byte) (int, error) {
	n, _, err := conn.readFrom(conn.currentHandle(), b)
	return n, err
}

// ReadFrom dequeues one datagram into b and returns its sender.
func (conn *Conn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	return conn.readFrom(conn.currentHandle(), b)
}

func (conn *Conn) readFrom(handle uint32, b []byte) (int, netip.AddrPort, error) {
	var backoffs uint
	for {
		conn.mu.Lock()
		if handle != conn.h.connid.Load() {
			conn.mu.Unlock()
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		n, _, raddr, err := conn.h.ReadNext(b)
		expired := isExpired(conn.rdead)
		conn.mu.Unlock()
		if err != lneto.ErrExhausted {
			return n, raddr, err
		} else if expired {
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
		conn._backoff.Do(backoffs)
		backoffs++
	}
}

// Write queues b as one datagram to the connected remote.
func (conn *Conn) Write(b []byte) (int, error) {
	return conn.write(conn.currentHandle(), b, netip.AddrPort{}, true)
}

// WriteTo queues b as one datagram to raddr. Fails with [lneto.ErrMismatch] if raddr is not a connected conn's remote.
func (conn *Conn) WriteTo(b []byte, raddr netip.AddrPort) (int, error) {
	return conn.write(conn.currentHandle(), b, raddr, false)
}

// write queues b to the connected remote if toRemote, else to raddr, retrying while queue is full.
func (conn *Conn) write(handle uint32, b []byte, raddr netip.AddrPort, toRemote bool) (int, error) {
	var backoffs uint
	for {
		conn.mu.Lock()
		if handle != conn.h.connid.Load() {
			conn.mu.Unlock()
			return 0, net.ErrClosed
		}
		var n int
		var err error
		if toRemote {
			n, err = conn.h.Write(b)
		} else {
			n, err = conn.h.WriteTo(b, conn.h.LocalPort(), raddr)
		}
		expired := isExpired(conn.wdead)
		conn.mu.Unlock()
		if err != lneto.ErrExhausted {
			return n, err // Success or permanent failure such as ErrShortBuffer.
		} else if expired {
			return 0, os.ErrDeadlineExceeded
		}
		conn._backoff.Do(backoffs)
		backoffs++
	}
}

func isExpired(deadline time.Time) bool {
	return !deadline.IsZero() && time.Since(deadline) > 0
}

// SetDeadline sets read and write deadlines. A zero value disables them.
func (conn *Conn) SetDeadline(t time.Time) error {
	return conn.setDeadline(conn.currentHandle(), t, true, true)
}

// SetReadDeadline sets the read deadline. A zero value disables it.
func (conn *Conn) SetReadDeadline(t time.Time) error {
	return conn.setDeadline(conn.currentHandle(), t, true, false)
}

// SetWriteDeadline sets the write deadline. A zero value disables it.
func (conn *Conn) SetWriteDeadline(t time.Time) error {
	return conn.setDeadline(conn.currentHandle(), t, false, true)
}

func (conn *Conn) setDeadline(handle uint32, t time.Time, read, write bool) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.isOpen(handle) {
		return net.ErrClosed
	}
	if read {
		conn.rdead = t
	}
	if write {
		conn.wdead = t
	}
	return nil
}

// isOpen reports whether handle's connection is open. Must hold [Conn.mu].
func (conn *Conn) isOpen(handle uint32) bool {
	return handle == conn.h.connid.Load() && conn.h.IsOpen()
}

// LocalAddr returns the local address set by [Conn.Open].
func (conn *Conn) LocalAddr() netip.AddrPort {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return netip.AddrPortFrom(conn.laddr, conn.h.LocalPort())
}

// LocalPort implements [lneto.StackNode].
func (conn *Conn) LocalPort() uint16 {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.LocalPort()
}

// RemoteAddrPort returns the connected remote, or zero value if unconnected.
func (conn *Conn) RemoteAddrPort() netip.AddrPort {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.RemoteAddrPort()
}

// Protocol implements [lneto.StackNode].
func (conn *Conn) Protocol() uint64 { return uint64(lneto.IPProtoUDP) }

// ConnectionID implements [lneto.StackNode]. Changes on Configure, Open and Abort.
func (conn *Conn) ConnectionID() *atomic.Uint32 { return &conn.h.connid }

// Demux implements [lneto.StackNode]. See [Handler.Demux].
func (conn *Conn) Demux(carrierData []byte, frameOffset int) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.Demux(carrierData, frameOffset)
}

// Encapsulate implements [lneto.StackNode]. See [Handler.Encapsulate].
func (conn *Conn) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.Encapsulate(carrierData, offsetToIP, offsetToFrame)
}

// currentHandle returns the handle of the current connection.
func (conn *Conn) currentHandle() uint32 { return conn.h.connid.Load() }

// HandleWith returns a handle bound to conn's current connection. Once it ends all [ConnHandle] methods return net.ErrClosed.
// userData is attached to the handle.
func (conn *Conn) HandleWith(userData any) ConnHandle {
	return ConnHandle{c: conn, handle: conn.currentHandle(), userdata: userData}
}

// BufferedInputNext returns the size of the next datagram to read.
func (conn *Conn) BufferedInputNext() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.BufferedInputNext()
}

// BufferedInput returns the number of unread payload bytes.
func (conn *Conn) BufferedInput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.BufferedInput()
}

// BufferedOutput returns the number of queued unsent payload bytes.
func (conn *Conn) BufferedOutput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.BufferedOutput()
}

// SizeInput returns the size of the receive buffer.
func (conn *Conn) SizeInput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.SizeInput()
}

// SizeOutput returns the size of the transmit buffer.
func (conn *Conn) SizeOutput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.SizeOutput()
}

// FreeOutput returns the number of free bytes in the transmit buffer.
func (conn *Conn) FreeOutput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.FreeOutput()
}

// FreeInput returns the number of free bytes in the receive buffer.
func (conn *Conn) FreeInput() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.h.FreeInput()
}

// ConnHandle is a [Conn] handle bound to a single connection. See [Conn.HandleWith].
type ConnHandle struct {
	c        *Conn
	handle   uint32
	userdata any
}

// IsValid reports whether the handle's connection has not been reopened or aborted since HandleWith.
func (p ConnHandle) IsValid() bool { return p.c.h.connid.Load() == p.handle }

// UserData returns the value [ConnHandle] was created with at [Conn.HandleWith].
func (p ConnHandle) UserData() any { return p.userdata }

// Conn returns the underlying [Conn], which may have been reopened for another connection.
func (p ConnHandle) Conn() *Conn { return p.c }

// Read is [Conn.Read] bound to the connection handle.
func (p ConnHandle) Read(b []byte) (int, error) {
	n, _, err := p.c.readFrom(p.handle, b)
	return n, err
}

// ReadFrom is [Conn.ReadFrom] bound to the connection handle.
func (p ConnHandle) ReadFrom(b []byte) (int, netip.AddrPort, error) { return p.c.readFrom(p.handle, b) }

// Write is [Conn.Write] bound to the connection handle.
func (p ConnHandle) Write(b []byte) (int, error) {
	return p.c.write(p.handle, b, netip.AddrPort{}, true)
}

// WriteTo is [Conn.WriteTo] bound to the connection handle.
func (p ConnHandle) WriteTo(b []byte, raddr netip.AddrPort) (int, error) {
	return p.c.write(p.handle, b, raddr, false)
}

// Close is [Conn.Close] bound to the connection handle.
func (p ConnHandle) Close() error { return p.c.close(p.handle) }

// SetDeadline is [Conn.SetDeadline] bound to the connection handle.
func (p ConnHandle) SetDeadline(t time.Time) error { return p.c.setDeadline(p.handle, t, true, true) }

// SetReadDeadline is [Conn.SetReadDeadline] bound to the connection handle.
func (p ConnHandle) SetReadDeadline(t time.Time) error {
	return p.c.setDeadline(p.handle, t, true, false)
}

// SetWriteDeadline is [Conn.SetWriteDeadline] bound to the connection handle.
func (p ConnHandle) SetWriteDeadline(t time.Time) error {
	return p.c.setDeadline(p.handle, t, false, true)
}

// LocalAddr returns the local address of the connection, or zero value if it ended.
func (p ConnHandle) LocalAddr() netip.AddrPort {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if p.handle != p.c.h.connid.Load() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(p.c.laddr, p.c.h.LocalPort())
}

// RemoteAddrPort returns the connected remote of the connection, or zero value if it ended or is unconnected.
func (p ConnHandle) RemoteAddrPort() netip.AddrPort {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if p.handle != p.c.h.connid.Load() {
		return netip.AddrPort{}
	}
	return p.c.h.RemoteAddrPort()
}
