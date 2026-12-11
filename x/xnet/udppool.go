package xnet

import (
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/udp"
)

// UDPPool implements [udp.Pool] for listeners and dials with all conns and buffers allocated up front.
// A conn returned with PutUDP is lent again once it is recyclable: aborted, or closed with tx drained.
//
// STUB: not implemented yet. [StackAsync.NewUDPPool] returns [lneto.ErrUnsupported].
type UDPPool struct {
	mu       sync.Mutex
	conns    []udp.Conn
	userData []any
	slots    []slotState
	// closingAt is the time the pool first saw a slot closed with unsent tx; 0 otherwise.
	closingAt      []int64
	mono           internal.Monotonic
	closingTimeout time.Duration
	logger         *slog.Logger
}

var _ udp.Pool = (*UDPPool)(nil)

// UDPPoolConfig configures a [UDPPool].
type UDPPoolConfig struct {
	// PoolSize is the maximum number of UDP sockets lent at once, shared by listeners and dials.
	PoolSize uint16
	// QueueSize bounds datagrams queued per direction of each conn.
	QueueSize int
	// TxBufSize and RxBufSize size each conn's buffers. Zero defaults to the stack MTU.
	TxBufSize int
	RxBufSize int
	// ClosingTimeout aborts a closed conn whose tx never drained, e.g. MAC never resolved. Must be > 0.
	ClosingTimeout time.Duration
	Logger         *slog.Logger
	// NewUserData creates the user data returned by GetUDP for each conn.
	NewUserData func() any
	// NewBackoff returns the Read/Write backoff of each conn. Must be non-nil.
	NewBackoff func() lneto.BackoffStrategy

	nanotime func() int64 // Set by StackAsync.
	mtu      uint16       // Set by StackAsync.
}

// NewUDPPool returns a pool timed by StackAsync's clock and sized by its MTU.
func (s *StackAsync) NewUDPPool(cfg UDPPoolConfig) (*UDPPool, error) {
	return nil, lneto.ErrUnsupported // STUB.
}

// GetUDP implements [udp.Pool].
func (p *UDPPool) GetUDP(local, remote netip.AddrPort) (*udp.Conn, any, error) {
	return nil, nil, lneto.ErrUnsupported // STUB.
}

// PutUDP implements [udp.Pool].
func (p *UDPPool) PutUDP(conn *udp.Conn) {} // STUB.

// CheckTimeouts aborts closed conns whose tx did not drain within ClosingTimeout.
func (p *UDPPool) CheckTimeouts() {} // STUB.

// NumberOfAcquired returns the number of conns not free for lending.
func (p *UDPPool) NumberOfAcquired() int { return 0 } // STUB.
