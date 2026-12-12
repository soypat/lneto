package xnet

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/udp"
)

// UDPPool implements [udp.Pool] with all conns and buffers allocated up front.
// A conn returned with PutUDP is lent again once recyclable: aborted, or closed with tx drained.
type UDPPool struct {
	mu        sync.Mutex
	conns     []udp.Conn
	userData  []any
	slots     []slotState
	closingAt []int64 // When pool first saw a returned conn closed with unsent datagrams. 0 otherwise.
	mono      internal.Monotonic
	// closingTimeout bounds how long a closed conn may hold unsent datagrams, i.e: peer MAC never resolved.
	closingTimeout time.Duration
	logger         *slog.Logger
}

var _ udp.Pool = (*UDPPool)(nil)

// UDPPoolConfig configures a [UDPPool].
type UDPPoolConfig struct {
	// PoolSize is the maximum number of UDP conns lent at once.
	PoolSize uint16
	// QueueSize is the number of datagrams each conn queues per direction. Zero defaults to 4.
	QueueSize int
	// TxBufSize and RxBufSize size each conn's buffers. Zero defaults to the stack MTU.
	TxBufSize int
	RxBufSize int
	// ClosingTimeout is how long a closed conn may keep unsent datagrams, i.e: peer MAC never resolved,
	// before the pool aborts it to lend it again. Must be positive.
	ClosingTimeout time.Duration
	Logger         *slog.Logger
	// NewUserData is used to create user data for each conn returned on GetUDP.
	NewUserData func() any
	// NewBackoff returns the Read/Write backoff of each conn. Must be non-nil.
	NewBackoff func() lneto.BackoffStrategy

	nanotime func() int64
	mtu      uint16
}

// NewUDPPool returns a pool of conns sized by the stack MTU and timed by StackAsync's clock.
func (s *StackAsync) NewUDPPool(cfg UDPPoolConfig) (*UDPPool, error) {
	s.mu.Lock()
	cfg.nanotime = s.mono.HAL()
	cfg.mtu = uint16(s.link.MTU())
	s.mu.Unlock()
	return newUDPPool(&cfg)
}

func newUDPPool(cfg *UDPPoolConfig) (*UDPPool, error) {
	if cfg.ClosingTimeout <= 0 {
		return nil, lneto.ErrInvalidConfig
	} else if cfg.NewBackoff == nil {
		return nil, lneto.ErrMissingHALConfig
	}
	// A datagram never exceeds MTU so one MTU per direction fits any datagram.
	setIfZero(&cfg.TxBufSize, int(cfg.mtu))
	setIfZero(&cfg.RxBufSize, int(cfg.mtu))
	setIfZero(&cfg.QueueSize, defaultUDPQueueSize)
	n := int(cfg.PoolSize)
	pool := &UDPPool{
		conns:          make([]udp.Conn, n),
		userData:       make([]any, n),
		slots:          make([]slotState, n),
		closingAt:      make([]int64, n),
		closingTimeout: cfg.ClosingTimeout,
		logger:         cfg.Logger,
	}
	pool.mono.Config(cfg.nanotime)
	allocPerConn := cfg.TxBufSize + cfg.RxBufSize
	bufSpace := make([]byte, n*allocPerConn)
	for i := range pool.conns {
		bufoff := i * allocPerConn
		txOff := bufoff + cfg.RxBufSize
		err := pool.conns[i].Configure(udp.ConnConfig{
			RxBuf:       bufSpace[bufoff:txOff],
			TxBuf:       bufSpace[txOff : txOff+cfg.TxBufSize],
			RxQueueSize: cfg.QueueSize,
			TxQueueSize: cfg.QueueSize,
			MTU:         cfg.mtu,
			RWBackoff:   cfg.NewBackoff(),
		})
		if err != nil {
			return nil, err
		}
		if cfg.NewUserData != nil {
			pool.userData[i] = cfg.NewUserData()
		}
	}
	return pool, nil
}

func setIfZero[T comparable](a *T, v T) {
	var z T
	if *a == z {
		*a = v
	}
}

// NumberOfAcquired returns the number of conns lent or returned but not yet recyclable.
func (p *UDPPool) NumberOfAcquired() (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.slots {
		if p.slots[i] == slotOwned || p.slots[i] == slotReturned && !p.isRecyclable(i) {
			n++
		}
	}
	return n
}

// GetUDP implements [udp.Pool]. It lends a free conn, else a returned recyclable one.
// Pool timeouts are checked before failing with [lneto.ErrExhausted].
func (p *UDPPool) GetUDP(local, remote netip.AddrPort) (conn *udp.Conn, userData any, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.debug("UDPPool:get")
	i := p.lendable()
	if i < 0 {
		p.checkTimeouts()
		i = p.lendable()
		if i < 0 {
			return nil, nil, lneto.ErrExhausted
		}
	}
	conn = &p.conns[i]
	conn.Abort() // Returned conns may hold unread datagrams; also ends their handles.
	p.slots[i] = slotOwned
	p.closingAt[i] = 0
	return conn, p.userData[i], nil
}

// lendable returns index of first free slot, else of first returned recyclable slot, else -1.
func (p *UDPPool) lendable() int {
	reuse := -1
	for i := range p.slots {
		switch {
		case p.slots[i] == slotFree:
			return i
		case reuse < 0 && p.slots[i] == slotReturned && p.isRecyclable(i):
			reuse = i
		}
	}
	return reuse
}

// PutUDP implements [udp.Pool]. conn is lent again once recyclable; its state is left untouched.
func (p *UDPPool) PutUDP(conn *udp.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.debug("UDPPool:put", slog.Uint64("lport", uint64(conn.LocalPort())))
	for i := range p.conns {
		if &p.conns[i] != conn {
			continue
		} else if p.slots[i] != slotOwned {
			panic("UDPPool: PutUDP of conn not lent")
		}
		p.slots[i] = slotReturned
		if p.isRecyclable(i) {
			p.free(i)
		}
		return
	}
	panic("conn does not belong to this pool")
}

func (p *UDPPool) free(i int) {
	p.slots[i] = slotFree
	p.closingAt[i] = 0
}

// CheckTimeouts frees returned recyclable conns and aborts returned closed ones holding unsent datagrams past ClosingTimeout.
// Conns still lent are left to their owner.
func (p *UDPPool) CheckTimeouts() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeouts()
}

func (p *UDPPool) checkTimeouts() {
	p.debug("UDPPool:checktimeouts")
	for i := range p.conns {
		if p.slots[i] != slotReturned {
			continue // Lent conns are their owner's to manage.
		}
		conn := &p.conns[i]
		closing := conn.IsRxClosed() && !conn.IsTxClosed() // Closed with unsent datagrams.
		switch {
		case !closing:
			// Recyclable: freed below. Returned conns cannot reopen so never open here.
		case p.closingAt[i] == 0:
			p.closingAt[i] = p.now() // Start timer of newly closing conn; cleared by free and GetUDP.
		case p.since(p.closingAt[i]) > p.closingTimeout:
			p.debug("UDPPool:abort-unsent", slog.Uint64("lport", uint64(conn.LocalPort())), slog.Int("unsent", conn.BufferedOutput()))
			conn.Abort()
		}
		if p.isRecyclable(i) {
			p.free(i)
		}
	}
}

// isRecyclable reports conn aborted or closed with tx drained. Unread rx is discarded by GetUDP's Abort.
func (p *UDPPool) isRecyclable(idx int) bool {
	return p.conns[idx].IsTxClosed() // Tx closed implies Rx closed.
}

func (p *UDPPool) since(t int64) time.Duration { return time.Duration(p.now() - t) }

func (p *UDPPool) now() int64 { return p.mono.Nanotime() }

func (p *UDPPool) debug(msg string, attrs ...slog.Attr) {
	if p.logger != nil {
		p.logger.LogAttrs(context.Background(), slog.LevelDebug, msg, attrs...)
	}
}
