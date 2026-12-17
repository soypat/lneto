package rtsp

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
)

// Transport is the reliable stream a RTSP connection runs over, i.e. [tcp.ConnHandle]. Messages and packets are handled
// in place in its receive buffer: [Conn] must be its only reader. Bound to one connection: once its generation moves on
// every method fails.
type Transport interface {
	lneto.ReaderBuffered
	// Generation returns the generation of the connection Transport is bound to and the counter that moves on
	// when it is reset, i.e. tcp's handle. Views from BufferedData are invalid once current.Load() != initial.
	// current is read-only, initial never changes.
	Generation() (initial uint32, current *atomic.Uint32)
	// WaitInput blocks until n bytes are buffered. io.EOF once no more can arrive; the read deadline applies.
	WaitInput(n int) error
	io.Writer
	io.Closer
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Handler is a RTSP endpoint over a stream which [Conn] drives, i.e. [HandlerClient].
type Handler interface {
	Reset()
	Open(dst []byte) (n int, err error)
	Recv(b []byte) (n int, err error)
	Send(dst []byte) (n int, err error)
	Request(m Method) error
	Close() error
	Pending() bool
	Err() error
	MinRecvBuffer() int
	MinSendBuffer() int
}

var _ Handler = (*HandlerClient)(nil) // Compile time check of interface implementation.

// Conn is a RTSP connection over a [Transport], safe for concurrent use. It adds only a send buffer to the Transport's.
// Nothing is received but within [Conn.Recv] and [Conn.Wait], which a single goroutine should call.
type Conn struct {
	mu  sync.Mutex // Guards h. Never held while blocked on tr.
	wmu sync.Mutex // Serializes writers. Taken before mu.
	h   Handler
	// Transport set by Open and cleared by Reset only, holding both locks.
	_tr Transport
	// _tr's generation as of Open. genCounter is nil while no transport is bound.
	gen        uint32
	genCounter *atomic.Uint32
	sbuf       []byte
	werr       error // Writes fail with it until Reset: a message was cut short, or Conn closed.
}

// Configure takes h, configured already, which must not be used while Conn receives, and sendBuf of at least
// h.MinSendBuffer() bytes. Valid before Open or after Reset.
func (c *Conn) Configure(h Handler, sendBuf []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c._tr != nil:
		return lneto.ErrBadState
	case h == nil || h.MinSendBuffer() == 0 || h.MinRecvBuffer() == 0:
		return lneto.ErrInvalidConfig
	case len(sendBuf) < h.MinSendBuffer():
		return lneto.ErrShortBuffer
	}
	c.h, c.sbuf = h, sendBuf
	return nil
}

// Open binds the Transport, owned by Conn until [Conn.Reset], and writes the first request. [Conn.Wait] for tracks to be set up.
func (c *Conn) Open(tr Transport) (err error) {
	if tr == nil {
		return lneto.ErrInvalidConfig
	}
	gen, genCounter := tr.Generation()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	var n int
	switch {
	case c.h == nil || c._tr != nil:
		err = lneto.ErrBadState
	case genCounter == nil:
		err = lneto.ErrInvalidConfig // Its reuse could not be detected under views of its buffer.
	case genCounter.Load() != gen:
		err = net.ErrClosed // Reset already.
	case tr.SizeInput() < c.h.MinRecvBuffer():
		err = lneto.ErrShortBuffer
	default:
		if n, err = c.h.Open(c.sbuf); err == nil {
			c._tr, c.gen, c.genCounter = tr, gen, genCounter
		}
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.write(tr, c.sbuf[:n])
}

// Wait receives until no request is pending. Returns the same errors as [Conn.Recv].
func (c *Conn) Wait() error {
	for {
		c.mu.Lock()
		err := c.isStale(c._tr)
		if err == nil {
			err = c.h.Err()
		}
		done := err != nil || !c.h.Pending()
		c.mu.Unlock()
		if done {
			return err
		} else if err = c.Recv(); err != nil {
			return err
		}
	}
}

// Request writes a request: PLAY, PAUSE, or OPTIONS and GET_PARAMETER which keep the session alive.
// Receive its answer with [Conn.Wait], or [Conn.Recv] as media arrives. [lneto.ErrExhausted] if one is pending already.
func (c *Conn) Request(m Method) error {
	c.mu.Lock()
	tr := c._tr
	err := c.isStale(tr)
	if err == nil {
		if err = c.h.Err(); err == nil {
			err = c.h.Request(m)
		}
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.flush(tr)
}

// Recv receives one message or media packet, blocking until it is whole, and writes what is owed to the server. Errors:
//   - [StatusCode] if the server refused a request. Conn goes on if [Conn.Err] is nil.
//   - [io.EOF] if the server closed the connection.
//   - [net.ErrClosed] once closed or the Transport is reset.
func (c *Conn) Recv() error {
	c.mu.Lock()
	tr := c._tr
	err := c.recv(tr)
	c.mu.Unlock()
	if ferr := c.flush(tr); err == nil {
		err = ferr
	}
	return err
}

// recv has h handle what is at the start of tr's buffer, waiting for it whole. Called holding mu, released while waiting.
func (c *Conn) recv(tr Transport) error {
	for {
		if err := c.isStale(tr); err != nil {
			return err
		}
		d0, d1, _ := tr.BufferedData() // Its error is WaitInput's to report: rings return io.EOF when empty.
		n, err := c.h.Recv(d0)
		if n > 0 {
			tr.ReadDiscard(n) // An error is a closed tr, which WaitInput reports.
			return err
		} else if err != nil {
			return err
		}
		want := len(d0) + 1
		if len(d0) > 0 && d0[0] == magicInterleaved {
			_, _, want, _ = NextInterleaved(d0)
		}
		buffered := len(d0) + len(d1)
		if buffered >= want {
			// It wraps around tr's buffer.
			if !tr.LinearizeInput() {
				return lneto.ErrUnsupported
			}
			continue
		}
		c.mu.Unlock()
		err = tr.WaitInput(want)
		c.mu.Lock()
		if serr := c.isStale(tr); serr != nil {
			return serr
		} else if err == io.EOF && buffered > 0 {
			return io.ErrUnexpectedEOF
		} else if err != nil {
			return err
		}
	}
}

// isStale reports why the transport snapshot currentTr no longer backs c: [lneto.ErrBadState] once
// Conn was Reset, [net.ErrClosed] once currentTr was. Called holding mu.
func (c *Conn) isStale(currentTr Transport) error {
	if currentTr == nil || c.genCounter == nil {
		return lneto.ErrBadState // Not bound.
	}
	start, current := currentTr.Generation()
	if start != c.gen || current != c.genCounter {
		return lneto.ErrBadState // Snapshot from before a Reset.
	} else if start != current.Load() {
		return net.ErrClosed
	}
	return nil
}

// flush writes all that h owes to tr.
func (c *Conn) flush(tr Transport) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.flushLocked(tr)
}

// flushLocked is flush called holding wmu.
func (c *Conn) flushLocked(tr Transport) error {
	for {
		c.mu.Lock()
		err := c.isStale(tr) // tr may be a snapshot from before a Reset: what h owes is not its.
		var n int
		if err == nil {
			n, err = c.h.Send(c.sbuf)
		}
		c.mu.Unlock()
		if err != nil || n == 0 {
			return err
		} else if err = c.write(tr, c.sbuf[:n]); err != nil {
			return err
		}
	}
}

// write writes message b to tr. A failure is kept: part of a message broke the stream. Called holding wmu.
func (c *Conn) write(tr Transport, b []byte) error {
	if c.werr == nil {
		_, c.werr = tr.Write(b)
	}
	return c.werr
}

// Err returns the error which ended the Handler, nil if it goes on.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h == nil {
		return nil
	}
	return c.h.Err()
}

// Close ends the session and closes the Transport. It does not wait for the server to answer.
// It waits on a write blocked in the Transport, which a past write deadline unblocks.
func (c *Conn) Close() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	tr := c._tr
	err := c.isStale(tr)
	if err == nil {
		err = c.h.Close()
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	err = c.flushLocked(tr)
	if err == net.ErrClosed {
		err = nil // All was written.
	}
	if cerr := tr.Close(); err == nil {
		err = cerr
	}
	return err
}

// Reset forgets the connection so another may be opened. It must be called before reusing the Transport.
// It ends a Recv waiting on the server.
func (c *Conn) Reset() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isStale(c._tr) == nil {
		c._tr.SetReadDeadline(time.Unix(1, 0))
	}
	if c.h != nil {
		c.h.Reset()
	}
	c._tr = nil
	c.gen, c.genCounter = 0, nil
	c.werr = nil
	clear(c.sbuf)
}

// transport returns the Transport set by Open, nil after Reset.
func (c *Conn) transport() Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c._tr
}

// SetDeadline sets the Transport's read and write deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetDeadline(t)
}

// SetReadDeadline sets the Transport's read deadline, which bounds Recv and Wait.
func (c *Conn) SetReadDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetReadDeadline(t)
}

// SetWriteDeadline sets the Transport's write deadline.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetWriteDeadline(t)
}
