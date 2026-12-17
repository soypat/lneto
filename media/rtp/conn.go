package rtp

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ntp"
)

var _ lneto.StackNode = (*Conn)(nil) // Compile time check of interface implementation.

// Conn is a [Receiver] safe for concurrent use: the user reads units while a stack, or a RTSP connection, demuxes packets.
type Conn struct {
	mu sync.Mutex
	r  Receiver

	_backoff lneto.BackoffStrategy
	rdead    time.Time
}

// Configure is [Receiver.Configure]. Requires [Config.RWBackoff].
func (conn *Conn) Configure(cfg Config) error {
	if cfg.RWBackoff == nil {
		return lneto.ErrMissingHALConfig
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	err := conn.r.Configure(cfg)
	if err == nil {
		conn._backoff = cfg.RWBackoff
	}
	return err
}

// Open is [Receiver.Open]. It clears the deadline.
func (conn *Conn) Open(localPort uint16) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.rdead = time.Time{}
	return conn.r.Open(localPort)
}

// Abort is [Receiver.Abort]. It unblocks [Conn.NextUnit].
func (conn *Conn) Abort() {
	conn.mu.Lock()
	conn.r.Abort()
	conn.mu.Unlock()
}

// Offer is [Receiver.Offer].
func (conn *Conn) Offer(section []byte) (accepted bool, err error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.Offer(section)
}

// Encoding is [Receiver.Encoding].
func (conn *Conn) Encoding() string {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.Encoding()
}

// ClockRate is [Receiver.ClockRate].
func (conn *Conn) ClockRate() uint32 {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.ClockRate()
}

// SenderTime is [Receiver.SenderTime].
func (conn *Conn) SenderTime() (wall ntp.Timestamp, timestamp uint32, ok bool) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.SenderTime()
}

// Stats is [Receiver.Stats].
func (conn *Conn) Stats() Stats {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.Stats()
}

// NextUnit blocks until a unit is complete and returns it. It is valid until the next call or conn is opened or configured,
// so a single goroutine should read. Errors:
//   - [io.EOF] if the sender left. It may return, i.e. after it was paused.
//   - [net.ErrClosed] if conn is not open or ended while waiting.
//   - [os.ErrDeadlineExceeded] if none is complete at the deadline.
func (conn *Conn) NextUnit() (Unit, error) {
	stream := conn.r.connID.Load()
	for backoffs := uint(0); ; backoffs++ {
		conn.mu.Lock()
		if stream != conn.r.connID.Load() {
			conn.mu.Unlock()
			return Unit{}, net.ErrClosed
		}
		unit, err := conn.r.NextUnit()
		expired := !conn.rdead.IsZero() && time.Since(conn.rdead) > 0
		backoff := conn._backoff
		conn.mu.Unlock()
		if err != lneto.ErrExhausted {
			return unit, err
		} else if expired {
			return Unit{}, os.ErrDeadlineExceeded
		}
		backoff.Do(backoffs)
	}
}

// SetReadDeadline sets the deadline of [Conn.NextUnit]. A zero value disables the deadline.
func (conn *Conn) SetReadDeadline(t time.Time) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.r.open {
		return net.ErrClosed
	}
	conn.rdead = t
	return nil
}

// LocalPort is [Receiver.LocalPort].
func (conn *Conn) LocalPort() uint16 {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.LocalPort()
}

// Protocol implements [lneto.StackNode].
func (conn *Conn) Protocol() uint64 { return conn.r.Protocol() }

// ConnectionID is [Receiver.ConnectionID].
func (conn *Conn) ConnectionID() *atomic.Uint32 { return conn.r.ConnectionID() }

// Encapsulate is [Receiver.Encapsulate].
func (conn *Conn) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.Encapsulate(carrierData, offsetToIP, offsetToFrame)
}

// Demux is [Receiver.Demux].
func (conn *Conn) Demux(carrierData []byte, frameOffset int) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.r.Demux(carrierData, frameOffset)
}

// Control is [Receiver.Control].
func (conn *Conn) Control() lneto.StackNode { return connControl{conn} }

// connControl is a Conn's RTCP side. It is a lone pointer, so it does not allocate as an interface.
type connControl struct{ conn *Conn }

func (c connControl) LocalPort() uint16            { return controlPort(c.conn.LocalPort()) }
func (c connControl) Protocol() uint64             { return c.conn.Protocol() }
func (c connControl) ConnectionID() *atomic.Uint32 { return c.conn.ConnectionID() }

// Encapsulate writes the report owed.
func (c connControl) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	c.conn.mu.Lock()
	defer c.conn.mu.Unlock()
	return receiverControl{&c.conn.r}.Encapsulate(carrierData, offsetToIP, offsetToFrame)
}

// Demux receives the compound RTCP packet at carrierData[frameOffset:].
func (c connControl) Demux(carrierData []byte, frameOffset int) error {
	c.conn.mu.Lock()
	defer c.conn.mu.Unlock()
	return receiverControl{&c.conn.r}.Demux(carrierData, frameOffset)
}
