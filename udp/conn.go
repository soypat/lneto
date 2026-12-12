package udp

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
)

// Pool lends configured [Conn]s to sockets. Must be safe for concurrent use.
type Pool interface {
	// GetUDP lends an aborted, configured Conn for local and remote (zero remote is unconnected), owned by caller until PutUDP.
	// Must not block. Denied with [lneto.ErrExhausted] if a Conn may free up later; any other error is final.
	GetUDP(local, remote netip.AddrPort) (conn *Conn, userData any, err error)
	// PutUDP ends caller ownership of conn without changing its state. It is lent again once the pool deems it recyclable, e.g. aborted, or closed with tx drained.
	PutUDP(conn *Conn)
}

// lnetopacketconn is the lneto interpretation of
// [net.PacketConn], making use of better types.
type lnetopacketconn interface { // size=16 (0x10)
	ReadFrom(p []byte) (n int, lport uint16, addr netip.AddrPort, err error)
	WriteTo(p []byte, lport uint16, addr netip.AddrPort) error
	Close() error
	// LocalAddr() netip.AddrPort
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

var _ lnetopacketconn = (*Conn)(nil)
var _ lneto.StackNode = (*Conn)(nil)

// Conn implements a UDP datagram socket with SOCK_DGRAM semantics.
// Each [Conn.Write] enqueues one datagram and each [Conn.Read] dequeues one complete datagram.
type Conn struct {
	mu  sync.Mutex
	mux Mux

	_backoff lneto.BackoffStrategy
	rdead    time.Time
	wdead    time.Time
}

func (conn *Conn) abort() {
	conn.mux.Abort()
	conn.rdead = time.Time{}
	conn.wdead = time.Time{}
}

// Abort resets the connection, discarding all buffered data and clearing deadlines.
func (conn *Conn) Abort() {
	conn.mu.Lock()
	conn.abort()
	conn.mu.Unlock()
}

// Configure initializes the connection with the given buffer and queue configuration.
// Must be called before [Conn.Open]. Calling Configure on an active connection aborts it.
func (conn *Conn) Configure(cfg ConnConfig) (err error) {
	if cfg.RWBackoff == nil {
		return lneto.ErrMissingHALConfig
	}
	conn.mu.Lock()
	conn.abort()
	err = conn.mux.Configure(cfg)
	if err == nil {
		conn._backoff = cfg.RWBackoff
	}
	conn.mu.Unlock()
	return err
}

var errStillOpen = errors.New("close udp conn before opening")

// Open sets the local port and remote address for the connection.
// An invalid remote address treats port as open to any incoming address and remote port.
func (conn *Conn) Open(localPort uint16, remoteAddr netip.AddrPort) error {
	return conn.OpenRange(localPort, 1, remoteAddr)
}

// OpenRange sets the local port range and remote address for the connection.
// An invalid remote address treats port as open to any incoming address and remote port.
func (conn *Conn) OpenRange(startLocalPort, nPortsInRange uint16, remoteAddr netip.AddrPort) error {
	conn.mu.Lock()
	err := conn.mux.Open(startLocalPort, nPortsInRange, remoteAddr)
	conn.mu.Unlock()
	return err
}

// AddLocalPortRange adds local ports to UDP port range on which to receive and send.
func (conn *Conn) AddLocalPortRange(startLocalPort, nPortsInRange uint16) error {
	conn.mu.Lock()
	err := conn.mux.AddLocalPortRange(startLocalPort, nPortsInRange)
	conn.mu.Unlock()
	return err
}

// IsClosed reports if handler cannot receive more data. User can still read data received previous to closing from buffer.
func (conn *Conn) IsRxClosed() bool {
	conn.mu.Lock()
	rxClosed := conn.mux.IsRxClosed()
	conn.mu.Unlock()
	return rxClosed
}

// IsTxClosed reports if handler cannot send more data.
func (conn *Conn) IsTxClosed() bool {
	conn.mu.Lock()
	txClosed := conn.mux.IsTxClosed()
	conn.mu.Unlock()
	return txClosed
}

// IsClosed reports if Mux cannot send, receive nor has buffered data.
func (conn *Conn) IsClosed() bool {
	conn.mu.Lock()
	fullClose := conn.isClosed(conn.currentHandle())
	conn.mu.Unlock()
	return fullClose
}

// isClosed reports handle's connection ended or has nothing left to exchange. Caller must hold conn.mu.
func (conn *Conn) isClosed(handle uint32) bool {
	return conn.mux.IsClosed() || conn.mux.connid.Load() != handle
}

// LocalPort returns the local port set by [Conn.Open].
func (conn *Conn) LocalPort() uint16 {
	conn.mu.Lock()
	p := conn.mux.LocalPort()
	conn.mu.Unlock()
	return p
}

// RemoteAddrPort returns the remote address and port [Conn.Open] was called with.
func (conn *Conn) RemoteAddrPort() netip.AddrPort {
	conn.mu.Lock()
	ap := conn.mux.RemoteAddrPort()
	conn.mu.Unlock()
	return ap
}

// Protocol returns [lneto.IPProtoUDP].
func (conn *Conn) Protocol() uint64 { return conn.mux.Protocol() }

// ConnectionID implements [lneto.StackNode.ConnectionID].
func (conn *Conn) ConnectionID() *atomic.Uint32 { return conn.mux.ConnectionID() }

// WriteTo enqueues a datagram from a port in the local range to an arbitrary address.
func (conn *Conn) WriteTo(b []byte, lport uint16, raddr netip.AddrPort) error {
	return conn.write(conn.currentHandle(), b, lport, raddr, false)
}

// Write enqueues a single datagram to be sent to remote address Conn was opened with. The entire payload is queued atomically.
func (conn *Conn) Write(b []byte) (int, error) {
	err := conn.write(conn.currentHandle(), b, conn.LocalPort(), netip.AddrPort{}, true)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (conn *Conn) write(handle uint32, b []byte, lport uint16, raddr netip.AddrPort, toRemote bool) error {
	var backoffs uint
	for {
		conn.mu.Lock()
		if handle != conn.mux.connid.Load() {
			conn.mu.Unlock()
			return net.ErrClosed
		}
		var err error
		if toRemote {
			err = conn.mux.Write(b)
		} else {
			err = conn.mux.WriteTo(b, lport, raddr)
		}
		expired := isExpired(conn.wdead)
		conn.mu.Unlock()
		if err != lneto.ErrExhausted {
			return err // Success(nil) or permanent failure such as ErrShortBuffer.
		} else if expired {
			return os.ErrDeadlineExceeded
		}
		conn.backoff(backoffs)
		backoffs++
	}
}

// ReadFrom dequeues next datagram into b discarding what does not fit (SOCK_DGRAM semantics).
// It returns the port it was destined for and the remote address it was received from.
func (conn *Conn) ReadFrom(b []byte) (n int, lport uint16, raddr netip.AddrPort, err error) {
	return conn.readNext(conn.currentHandle(), b)
}

// Read dequeues next datagram into b discarding what does not fit (SOCK_DGRAM semantics).
func (conn *Conn) Read(b []byte) (int, error) {
	n, _, _, err := conn.readNext(conn.currentHandle(), b)
	return n, err
}

func (conn *Conn) readNext(handle uint32, b []byte) (n int, lport uint16, raddr netip.AddrPort, _ error) {
	var backoffs uint
	for {
		conn.mu.Lock()
		if handle != conn.mux.connid.Load() {
			conn.mu.Unlock()
			return 0, 0, raddr, net.ErrClosed
		}
		var err error
		n, lport, raddr, err = conn.mux.ReadNext(b)
		expired := isExpired(conn.rdead)
		conn.mu.Unlock()
		if err != lneto.ErrExhausted {
			return n, lport, raddr, err
		} else if expired {
			return 0, 0, raddr, os.ErrDeadlineExceeded
		}
		conn.backoff(backoffs)
		backoffs++
	}
}

// Close marks the connection as closed. Subsequent calls to [Conn.Write] and
// [Conn.Demux] return [net.ErrClosed]. [Conn.Read] continues to return buffered
// data until exhausted, then returns [net.ErrClosed].
func (conn *Conn) Close() error { return conn.close(conn.currentHandle()) }

func (conn *Conn) close(handle uint32) (err error) {
	conn.mu.Lock()
	if handle != conn.mux.connid.Load() {
		err = net.ErrClosed
	} else {
		conn.mux.Close()
	}
	conn.mu.Unlock()
	return err
}

// Demux receives an incoming UDP payload into the rx ring buffer.
func (conn *Conn) Demux(carrierData []byte, frameOffset int) (err error) {
	conn.mu.Lock()
	err = conn.mux.Demux(carrierData, frameOffset)
	conn.mu.Unlock()
	return err
}

// Encapsulate writes a queued outgoing datagram into the carrier buffer.
func (conn *Conn) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (n int, err error) {
	conn.mu.Lock()
	n, err = conn.mux.Encapsulate(carrierData, offsetToIP, offsetToFrame)
	conn.mu.Unlock()
	return n, err
}

// SetDeadline sets both the read and write deadlines. A zero value disables the deadline.
func (conn *Conn) SetDeadline(t time.Time) (err error) {
	return conn.setDeadlines(conn.currentHandle(), t, true, true)
}

// SetReadDeadline sets the read deadline. A zero value disables the deadline.
func (conn *Conn) SetReadDeadline(t time.Time) (err error) {
	return conn.setDeadlines(conn.currentHandle(), t, true, false)
}

// SetWriteDeadline sets the write deadline. A zero value disables the deadline.
func (conn *Conn) SetWriteDeadline(t time.Time) (err error) {
	return conn.setDeadlines(conn.currentHandle(), t, false, true)
}

func (conn *Conn) setDeadlines(handle uint32, t time.Time, read, write bool) (err error) {
	conn.mu.Lock()
	if conn.isClosed(handle) {
		err = net.ErrClosed
	} else {
		if read {
			conn.rdead = t
		}
		if write {
			conn.wdead = t
		}
	}
	conn.mu.Unlock()
	return err
}

func isExpired(deadline time.Time) bool { return !deadline.IsZero() && time.Since(deadline) > 0 }

// BufferedInputNext returns size of next datagram ready to be read. Be aware datagrams can have zero length. See BufferedInputQueue for datagrams available.
func (conn *Conn) BufferedInputNext() int {
	conn.mu.Lock()
	n := conn.mux.BufferedInputNext()
	conn.mu.Unlock()
	return n
}

// BufferedInputQueue returns the number of datagrams stored in queue ready to be read. Use this for checking when to call ReadNext.
func (conn *Conn) BufferedInputQueue() int {
	conn.mu.Lock()
	n := conn.mux.BufferedInputQueue()
	conn.mu.Unlock()
	return n
}

// BufferedInput returns the number of unread bytes in the receive buffer.
func (conn *Conn) BufferedInput() int {
	conn.mu.Lock()
	n := conn.mux.BufferedInput()
	conn.mu.Unlock()
	return n
}

// BufferedUnsent returns the number of written but unsent bytes in the transmit buffer.
func (conn *Conn) BufferedOutput() int {
	conn.mu.Lock()
	n := conn.mux.BufferedOutput()
	conn.mu.Unlock()
	return n
}

// SizeInput returns the total size of the receive ring buffer.
func (conn *Conn) SizeInput() int {
	conn.mu.Lock()
	n := conn.mux.SizeInput()
	conn.mu.Unlock()
	return n
}

// SizeOutput returns the total size of the transmit ring buffer.
func (conn *Conn) SizeOutput() int {
	conn.mu.Lock()
	n := conn.mux.SizeOutput()
	conn.mu.Unlock()
	return n
}

// FreeOutput returns the number of free bytes in the transmit buffer.
// This tells the user how many bytes can be written with Write method before write failing.
func (conn *Conn) FreeOutput() int {
	conn.mu.Lock()
	n := conn.mux.FreeOutput()
	conn.mu.Unlock()
	return n
}

// FreeInput returns the number of free bytes in the receive buffer.
func (conn *Conn) FreeInput() int {
	conn.mu.Lock()
	n := conn.mux.FreeInput()
	conn.mu.Unlock()
	return n
}

func (conn *Conn) backoff(consecutiveBackoffs uint) {
	conn._backoff.Do(consecutiveBackoffs)
}

// currentHandle returns the handle of the current connection.
func (conn *Conn) currentHandle() uint32 { return conn.mux.connid.Load() }

// HandleWith returns a handle bound to [Conn]'s current connection. Once that connection ends
// (Configure, Open or Abort) all [ConnHandle] methods return [net.ErrClosed].
// userData is attached to the [ConnHandle] for the duration of its life.
func (conn *Conn) HandleWith(userData any) ConnHandle {
	return ConnHandle{c: conn, handle: conn.currentHandle(), userdata: userData}
}

var _ lnetopacketconn = ConnHandle{}

// ConnHandle is a [Conn] handle bound to a single connection. See [Conn.HandleWith].
type ConnHandle struct {
	c        *Conn
	handle   uint32
	userdata any
}

// IsValid reports whether the handle's connection was not reopened or aborted since HandleWith.
func (p ConnHandle) IsValid() bool { return p.c != nil && p.c.mux.connid.Load() == p.handle }

// IsClosed reports whether the handle's connection ended or can neither send, receive nor be read from.
func (p ConnHandle) IsClosed() bool {
	if p.c == nil {
		return true
	}
	p.c.mu.Lock()
	closed := p.c.isClosed(p.handle)
	p.c.mu.Unlock()
	return closed
}

// UserData returns the value [ConnHandle] was created with at [Conn.HandleWith].
func (p ConnHandle) UserData() any { return p.userdata }

// Conn returns the underlying [Conn], which may have been reopened for another connection.
func (p ConnHandle) Conn() *Conn { return p.c }

// Read is [Conn.Read] bound to the connection handle.
func (p ConnHandle) Read(b []byte) (int, error) {
	n, _, _, err := p.c.readNext(p.handle, b)
	return n, err
}

// ReadFrom is [Conn.ReadFrom] bound to the connection handle.
func (p ConnHandle) ReadFrom(b []byte) (n int, lport uint16, raddr netip.AddrPort, err error) {
	return p.c.readNext(p.handle, b)
}

// Write is [Conn.Write] bound to the connection handle.
func (p ConnHandle) Write(b []byte) (int, error) {
	err := p.c.write(p.handle, b, 0, netip.AddrPort{}, true)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteTo is [Conn.WriteTo] bound to the connection handle.
func (p ConnHandle) WriteTo(b []byte, lport uint16, raddr netip.AddrPort) error {
	return p.c.write(p.handle, b, lport, raddr, false)
}

// Close is [Conn.Close] bound to the connection handle.
func (p ConnHandle) Close() error { return p.c.close(p.handle) }

// SetDeadline is [Conn.SetDeadline] bound to the connection handle.
func (p ConnHandle) SetDeadline(t time.Time) error { return p.c.setDeadlines(p.handle, t, true, true) }

// SetReadDeadline is [Conn.SetReadDeadline] bound to the connection handle.
func (p ConnHandle) SetReadDeadline(t time.Time) error {
	return p.c.setDeadlines(p.handle, t, true, false)
}

// SetWriteDeadline is [Conn.SetWriteDeadline] bound to the connection handle.
func (p ConnHandle) SetWriteDeadline(t time.Time) error {
	return p.c.setDeadlines(p.handle, t, false, true)
}

// LocalPort is [Conn.LocalPort] bound to the connection handle; zero if the connection ended.
func (p ConnHandle) LocalPort() uint16 {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if p.handle != p.c.mux.connid.Load() {
		return 0
	}
	return p.c.mux.LocalPort()
}

// RemoteAddrPort is [Conn.RemoteAddrPort] bound to the connection handle; zero if the connection ended.
func (p ConnHandle) RemoteAddrPort() netip.AddrPort {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if p.handle != p.c.mux.connid.Load() {
		return netip.AddrPort{}
	}
	return p.c.mux.RemoteAddrPort()
}
