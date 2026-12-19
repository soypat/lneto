package xnet

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/tcp"
)

// TCPPool implements [tcp.Pool] for listeners and dials with all conns and buffers allocated up front.
// A conn returned with PutTCP is lent again once [tcp.Conn.IsRecyclable].
type TCPPool struct {
	mu             sync.Mutex
	conns          []tcp.Conn
	userData       []any
	slots          []slotState
	acquiredAt     []int64
	closingAt      []int64
	abortedAt      []int64
	mono           internal.Monotonic
	estbTimeout    time.Duration
	closingTimeout time.Duration
	logger         *slog.Logger
}

var _ tcp.Pool = (*TCPPool)(nil)

// slotState tracks who owns a [TCPPool] conn.
type slotState uint8

const (
	slotFree     slotState = iota // Lendable.
	slotOwned                     // Lent by GetTCP: caller owns conn until PutTCP.
	slotReturned                  // PutTCP called: lendable once conn is recyclable.
)

type TCPPoolConfig struct {
	// PoolSize is the maximum number of TCP connections lent at once, shared by listeners and dials:
	// a busy listener makes dials wait up to [StackGoConfig.TCPDialTimeout], then fail with [lneto.ErrExhausted].
	// Established conns never time out: a conn the user never closes holds its slot for good.
	PoolSize  uint16
	QueueSize int
	TxBufSize int
	RxBufSize int

	Logger     *slog.Logger
	ConnLogger *slog.Logger

	// EstablishedTimeout sets the timeout for an incoming TCP connection since it is acquired until it is established.
	// If the connection does not establish in this time it will be closed by the pool. Dials are bounded by the dialer.
	EstablishedTimeout time.Duration
	// ClosingTimeout sets the timeout for a TCP connection to close and be returned to Pool.
	// If the connection is not closed in this time it will be aborted by the pool.
	ClosingTimeout time.Duration
	// NewUserData is used to create user data used for each individual TCP connection and returned on GetTCP.
	NewUserData func() any
	// NewBackoff returns the backoff to use for every newly configured TCP connection. Must be non-nil.
	// This should always return a static(non-method) function unless you know what you are doing.
	NewBackoff func() lneto.BackoffStrategy
	// NewPolicy if non-nil creates a [tcp.Policy] for each [tcp.Conn] of the pool.
	// NewPolicy should not return reused policies unless the algorithm is stateless. See [tcp.Policy] for more information.
	NewPolicy func() tcp.Policy

	// NanoTime returns the current monotonic time in nanoseconds.
	// Nanotime is monotonic clock used for pool timeout tracking.
	// Retransmission timing is not driven by this clock: a [tcp.Policy] carries
	// its own. See [TCPPoolConfig.NewPolicy].
	nanotime func() int64
}

// NewTCPPool returns a pool timed by StackAsync's clock.
func (s *StackAsync) NewTCPPool(cfg TCPPoolConfig) (*TCPPool, error) {
	s.mu.Lock()
	cfg.nanotime = s.mono.HAL()
	s.mu.Unlock()
	return newTCPPool(&cfg)
}

func newTCPPool(cfg *TCPPoolConfig) (*TCPPool, error) {
	if cfg.EstablishedTimeout <= 0 || cfg.ClosingTimeout <= 0 {
		return nil, lneto.ErrInvalidConfig
	} else if cfg.NewBackoff == nil {
		return nil, lneto.ErrMissingHALConfig
	}
	n := int(cfg.PoolSize)
	pool := &TCPPool{
		acquiredAt:     make([]int64, n),
		closingAt:      make([]int64, n),
		abortedAt:      make([]int64, n),
		conns:          make([]tcp.Conn, n),
		userData:       make([]any, n),
		slots:          make([]slotState, n),
		estbTimeout:    cfg.EstablishedTimeout,
		closingTimeout: cfg.ClosingTimeout,
		logger:         cfg.Logger,
	}
	pool.mono.Config(cfg.nanotime)
	allocPerConn := cfg.TxBufSize + cfg.RxBufSize
	bufSpace := make([]byte, n*allocPerConn)
	for i := range pool.conns {
		bufoff := i * allocPerConn
		txOff := bufoff + cfg.RxBufSize
		conncfg := tcp.ConnConfig{
			RxBuf:             bufSpace[bufoff:txOff],
			TxBuf:             bufSpace[txOff : txOff+cfg.TxBufSize],
			TxPacketQueueSize: cfg.QueueSize,
			Logger:            cfg.ConnLogger,
			RWBackoff:         cfg.NewBackoff(),
		}
		if cfg.NewPolicy != nil {
			// One Policy per connection: it shadows that connection's send
			// sequence space and so cannot be shared.
			conncfg.Policy = cfg.NewPolicy()
		}
		err := pool.conns[i].Configure(conncfg)
		if err != nil {
			return nil, err
		}
		if cfg.NewUserData != nil {
			pool.userData[i] = cfg.NewUserData()
		}
	}
	return pool, nil
}

// NumberOfAcquired returns the number of conns lent or returned but not yet recyclable.
func (p *TCPPool) NumberOfAcquired() (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.slots {
		if p.slots[i] == slotOwned || p.slots[i] == slotReturned && !p.conns[i].IsRecyclable() {
			n++
		}
	}
	return n
}

// GetTCP implements [tcp.Pool]. It lends a free conn, else a returned recyclable one.
// Pool timeouts are checked before failing with [lneto.ErrExhausted] since dial-only pools have no listener to drive them.
func (p *TCPPool) GetTCP(local, remote netip.AddrPort, active bool) (conn *tcp.Conn, userData any, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.debug("TCPPool:get")
	i := p.lendable()
	if i < 0 {
		p.checkTimeouts()
		i = p.lendable()
		if i < 0 {
			return nil, nil, lneto.ErrExhausted
		}
	}
	conn = &p.conns[i]
	conn.Abort() // Returned conns may linger in TIME-WAIT; also ends their handles.
	p.slots[i] = slotOwned
	p.acquiredAt[i] = p.now()
	p.closingAt[i] = 0
	p.abortedAt[i] = 0
	return conn, p.userData[i], nil
}

// lendable returns index of first free slot, else of first returned recyclable slot, else -1.
func (p *TCPPool) lendable() int {
	reuse := -1
	for i := range p.slots {
		switch {
		case p.slots[i] == slotFree:
			return i
		case reuse < 0 && p.slots[i] == slotReturned && p.conns[i].IsRecyclable():
			reuse = i
		}
	}
	return reuse
}

// PutTCP implements [tcp.Pool]. conn is lent again once recyclable; its state is left untouched.
func (p *TCPPool) PutTCP(conn *tcp.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.debug("TCPPool:put", slog.Uint64("lport", uint64(conn.LocalPort())))
	for i := range p.conns {
		if &p.conns[i] != conn {
			continue
		} else if p.slots[i] != slotOwned {
			panic("TCPPool: PutTCP of conn not lent")
		}
		p.slots[i] = slotReturned
		if conn.IsRecyclable() {
			p.free(i)
		}
		return
	}
	panic("conn does not belong to this pool")
}

func (p *TCPPool) free(i int) {
	p.slots[i] = slotFree
	p.acquiredAt[i] = 0
	p.abortedAt[i] = 0
	p.closingAt[i] = 0
}

// CheckTimeouts implements [tcp.Pool]. Aborts incoming conns not established within EstablishedTimeout
// and conns not closed within ClosingTimeout.
func (p *TCPPool) CheckTimeouts() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeouts()
}

func (p *TCPPool) checkTimeouts() {
	p.debug("TCPPool:checktimeouts")
	for i := range p.conns {
		if p.slots[i] == slotFree {
			continue
		}
		conn := &p.conns[i]
		if p.slots[i] == slotReturned && conn.IsRecyclable() {
			p.free(i)
			continue
		}
		st := conn.State()
		switch {
		case st == tcp.StateListen || st == tcp.StateSynRcvd:
			// Incoming conn did not establish in time: syn-flood defense.
			if p.since(p.acquiredAt[i]) > p.estbTimeout {
				conn.Abort()
			}
		case st.IsClosing() || st.IsClosed() && !conn.AwaitingSynSend():
			if p.closingAt[i] == 0 {
				p.closingAt[i] = p.now()
			} else if p.abortedAt[i] == 0 && p.since(p.closingAt[i]) > p.closingTimeout {
				p.abortedAt[i] = p.now()
				conn.Abort()
			} else if p.abortedAt[i] != 0 && p.since(p.abortedAt[i]) > 10*time.Second {
				p.debug("TCPPool:aborted-not-returned", slog.Uint64("lport", uint64(conn.LocalPort())), slog.Uint64("rport", uint64(conn.RemotePort())), slog.String("state", st.String()))
			}
		default:
			p.closingAt[i] = 0 // Open, or dial in progress which the dialer bounds.
		}
		if p.slots[i] == slotReturned && conn.IsRecyclable() {
			p.free(i) // Aborted above.
		}
	}
}

func (p *TCPPool) since(t int64) time.Duration {
	return time.Duration(p.now() - t)
}

func (p *TCPPool) now() int64 {
	return p.mono.Nanotime()
}

func (p *TCPPool) trace(msg string, attrs ...slog.Attr) {
	p.log(slog.LevelDebug-2, msg, attrs...)
}
func (p *TCPPool) debug(msg string, attrs ...slog.Attr) {
	p.log(slog.LevelDebug, msg, attrs...)
}
func (p *TCPPool) log(lvl slog.Level, msg string, attrs ...slog.Attr) {
	if p.logger != nil {
		p.logger.LogAttrs(context.Background(), lvl, msg, attrs...)
	}
}
