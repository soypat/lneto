package tlsauto

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// Transport is the reliable stream Conn runs over, i.e. tcp.Conn. Records are decrypted in place
// in its receive buffer: Conn must be its only reader.
type Transport interface {
	lneto.ReaderBuffered
	// IsValid checks if Transport connection was not reset since instantiation. Views from [lneto.ReaderBuffered.BufferedData] are invalid on false return.
	IsValid() bool
	// WaitInput blocks until n bytes are buffered. io.EOF once no more can arrive; the read deadline applies.
	WaitInput(n int) error
	io.Writer
	io.Closer
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Handler is a TLS 1.3 endpoint over records which Conn drives, i.e. [HandlerClient].
type Handler interface {
	Reset()
	Open(dst []byte) (n int, err error)
	Recv(b []byte) (n int, app []byte, err error)
	Send(dst []byte) (n int, err error)
	Seal(dst, p []byte) (n, np int, err error)
	Close() error
	HandshakeDone() bool
	ErrReason() (alert tlsraw.AlertDescription, side AlertSide, err error)
	ALPN() string
	MinRecvBuffer() int
	MinSendBuffer() int
}

var _ Handler = (*HandlerClient)(nil) // compile-time check of interface implementation.

// ConnConfig holds a [Conn]'s optional settings, each off at its zero value. None yet.
type ConnConfig struct {
}

// Conn is a TLS 1.3 connection over a [Transport], the TLS counterpart to tcp.Conn. Received
// records are decrypted and read in place in the Transport's buffer; Conn adds only sendBuf.
// Read and Write may be called concurrently.
type Conn struct {
	mu   sync.Mutex // Guards h, rec and app. Never held while blocked on tr.
	wmu  sync.Mutex // Serializes writers so records reach transport in sealed order. Taken before mu.
	h    Handler
	tr   Transport // Set by Open and Reset holding both locks.
	sbuf []byte    // sendBuf of Configure.
	rec  []byte    // Record in tr's buffer app views; wiped and discarded once app is read.
	app  []byte    // Unread plaintext of rec.
	werr error     // A failed tr.Write left a partial record on the wire: writes fail until Reset.
}

// Configure takes h, configured already, which c drives and resets on [Conn.Reset], and sendBuf,
// which holds records sealed on their way to the Transport: required >= h.MinSendBuffer(), larger
// seals fewer, bigger records. cfg holds optional settings, nil for none. Valid before Open or after Reset.
func (c *Conn) Configure(h Handler, sendBuf []byte, cfg *ConnConfig) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.tr != nil:
		return lneto.ErrBadState
	case h == nil || h.MinSendBuffer() == 0 || h.MinRecvBuffer() == 0:
		return lneto.ErrInvalidConfig
	case len(sendBuf) < h.MinSendBuffer():
		return lneto.ErrShortBuffer
	}
	c.h, c.sbuf = h, sendBuf
	return nil
}

// Open binds transport and writes the Handler's first flight, a client's ClientHello, to it.
// A transport buffer smaller than Handler.MinRecvBuffer returns [lneto.ErrShortBuffer]. Valid configured.
func (c *Conn) Open(tr Transport) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	var n int
	var err error
	switch {
	case c.h == nil || c.tr != nil || tr == nil:
		err = lneto.ErrBadState
	case tr.SizeInput() < c.h.MinRecvBuffer():
		err = lneto.ErrShortBuffer
	default:
		if n, err = c.h.Open(c.sbuf); err == nil {
			c.tr = tr
		}
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.write(c.sbuf[:n])
}

// Reset wipes sendBuf and the record held in the Transport unless it was reset under it, resets the
// Handler and unbinds the Transport without closing it, leaving c ready to Open. Valid in any state.
func (c *Conn) Reset() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.release()
	if c.h != nil {
		c.h.Reset()
	}
	clear(c.sbuf)
	c.tr, c.werr = nil, nil
}

// Handshake completes the handshake, which Read, Write and WaitInput do on their first call.
func (c *Conn) Handshake() error {
	c.mu.Lock()
	open, done := c.tr != nil, c.tr != nil && c.h.HandshakeDone()
	c.mu.Unlock()
	if done {
		return nil
	} else if !open {
		return lneto.ErrBadState
	}
	c.wmu.Lock() // Writers wait on the handshake; a second caller finds it done.
	defer c.wmu.Unlock()
	for {
		if err := c.flush(); err != nil {
			return err
		}
		c.mu.Lock()
		var err error
		switch {
		case c.tr == nil:
			err = lneto.ErrBadState
		case c.h.HandshakeDone():
			c.mu.Unlock()
			return nil
		case c.rec != nil:
			err = lneto.ErrBadState // Application data before the handshake's end.
		default:
			_, err = c.recv(true)
		}
		c.mu.Unlock()
		if err != nil {
			c.flush() // The alert of a failure.
			return err
		}
	}
}

// Read reads plaintext into p, completing the handshake first. It returns io.EOF after the peer's
// close_notify, io.ErrUnexpectedEOF when the Transport ends before it and [net.ErrClosed] once it is reset.
func (c *Conn) Read(p []byte) (n int, err error) {
	if err = c.Handshake(); err != nil || len(p) == 0 {
		return 0, err
	}
	c.mu.Lock()
	if c.tr == nil {
		err = lneto.ErrBadState
	} else if err = c.fill(true); err == nil {
		n = copy(p, c.app)
		if c.stale() {
			clear(p[:n]) // Copied from memory reused by another connection.
			n, err = 0, net.ErrClosed
		} else {
			c.app = c.app[n:]
			if len(c.app) == 0 {
				c.release() // Plaintext wiped and room freed at once.
			}
		}
	}
	c.mu.Unlock()
	c.sendOwed(err)
	return n, err
}

// Write seals p into records of up to len(sendBuf) and writes them to the Transport, completing
// the handshake first. A failed Transport write fails every later Write.
func (c *Conn) Write(p []byte) (n int, err error) {
	if err = c.Handshake(); err != nil {
		return 0, err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.tr == nil {
		return 0, lneto.ErrBadState
	} else if c.werr != nil {
		return 0, c.werr
	}
	for {
		c.mu.Lock()
		m, np, err := c.h.Seal(c.sbuf, p[n:])
		c.mu.Unlock()
		if err != nil {
			c.flush() // The alert of a failure.
			return n, err
		} else if m == 0 {
			return n, nil
		} else if err = c.write(c.sbuf[:m]); err != nil {
			return n, err
		}
		n += np
	}
}

// Close owes the peer close_notify, writes it and closes the Transport, which for tcp.Conn is a
// half-close too: Read goes on until the peer's close_notify. An alert owed is written all the same.
func (c *Conn) Close() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	if c.tr == nil {
		c.mu.Unlock()
		return lneto.ErrBadState
	}
	err := c.h.Close()
	c.mu.Unlock()
	if ferr := c.flush(); err == nil {
		err = ferr
	}
	if cerr := c.tr.Close(); err == nil {
		err = cerr
	}
	return err
}

// BufferedData returns the unread plaintext of the record received, handling buffered records
// without blocking when there is none. Implements [lneto.ReaderBuffered].
func (c *Conn) BufferedData() (data0, data1 []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tr == nil {
		return nil, nil, lneto.ErrBadState
	}
	if err = c.fill(false); err == nil && c.stale() {
		err = net.ErrClosed
	}
	return c.app, nil, err
}

// ReadDiscard consumes up to n bytes of BufferedData. Implements [lneto.ReaderBuffered].
// [net.ErrClosed] if the Transport was reset under the data: drop what was made of it.
func (c *Conn) ReadDiscard(n int) (int, error) {
	if n < 0 {
		return 0, lneto.ErrInvalidLengthField
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stale() {
		return 0, net.ErrClosed
	}
	n = min(n, len(c.app))
	c.app = c.app[n:]
	if len(c.app) == 0 {
		c.release()
	}
	return n, nil
}

// LinearizeInput returns false: BufferedData is always one record's contiguous plaintext.
func (c *Conn) LinearizeInput() bool { return false }

// SizeInput returns the most plaintext a record holds, 0 before Configure.
func (c *Conn) SizeInput() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sizeInput()
}

func (c *Conn) sizeInput() int {
	if c.h == nil {
		return 0
	}
	return c.h.MinRecvBuffer() - tlsraw.SizeHeaderRecord - recordSlack
}

// WaitInput blocks until BufferedData holds n bytes. Records never coalesce: a record holding fewer
// returns [lneto.ErrShortBuffer], n past SizeInput [lneto.ErrBufferFull]. Conn is no Transport.
func (c *Conn) WaitInput(n int) error {
	c.mu.Lock()
	size := c.sizeInput()
	c.mu.Unlock()
	if n > size {
		return lneto.ErrBufferFull
	} else if err := c.Handshake(); err != nil {
		return err
	}
	c.mu.Lock()
	var err error
	if c.tr == nil {
		err = lneto.ErrBadState
	} else if err = c.fill(true); err == nil && c.stale() {
		err = net.ErrClosed
	} else if err == nil && len(c.app) < n {
		err = lneto.ErrShortBuffer
	}
	c.mu.Unlock()
	if err != lneto.ErrShortBuffer {
		c.sendOwed(err)
	}
	return err
}

// ErrReason returns the Handler's failure and the alert behind it.
func (c *Conn) ErrReason() (alert tlsraw.AlertDescription, side AlertSide, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h == nil {
		return 0, SideOK, nil
	}
	return c.h.ErrReason()
}

// ALPN returns the protocol the peer selected, "" if none.
func (c *Conn) ALPN() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h == nil {
		return ""
	}
	return c.h.ALPN()
}

// SetDeadline sets the Transport's read and write deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetDeadline(t)
}

// SetReadDeadline sets the Transport's read deadline, which bounds Read, Handshake and WaitInput.
func (c *Conn) SetReadDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetReadDeadline(t)
}

// SetWriteDeadline sets the Transport's write deadline, which bounds Write, Handshake and Close.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	tr := c.transport()
	if tr == nil {
		return lneto.ErrBadState
	}
	return tr.SetWriteDeadline(t)
}

func (c *Conn) transport() Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tr
}

// fill has app view plaintext, handling records until one carries application data or, unless
// wait, until transport holds no whole record. Called holding mu.
func (c *Conn) fill(wait bool) error {
	for len(c.app) == 0 {
		c.release()
		handled, err := c.recv(wait)
		if err != nil || !handled && !wait {
			return err
		}
	}
	return nil
}

// recv handles tr's next record, left in transport for app to view when it is application data, waiting
// for it whole when wait. Called holding mu with no record held; mu is released while transport blocks.
func (c *Conn) recv(wait bool) (handled bool, err error) {
	tr := c.tr
	for {
		d0, d1, _ := tr.BufferedData() // Its error is WaitInput's to report: rings return io.EOF when empty.
		n, app, err := c.h.Recv(d0)
		if !tr.IsValid() {
			return false, net.ErrClosed // Reset under d0: what Recv made of it is not this connection's.
		} else if n > 0 {
			if app != nil {
				c.rec, c.app = d0[:n], app
			} else {
				tr.ReadDiscard(n) // Recv wiped it. An error is a closed tr, which WaitInput reports.
			}
			return true, err
		} else if err != nil {
			return false, err
		}
		_, _, want, _ := tlsraw.NextRecord(d0) // The record's length once its header is in d0.
		want = max(want, tlsraw.SizeHeaderRecord)
		if len(d0)+len(d1) >= want {
			// The record or its header wraps tr's buffer: join it so Recv checks the header first.
			if !tr.LinearizeInput() {
				return false, lneto.ErrUnsupported
			}
			continue
		} else if !wait {
			return false, nil
		}
		c.mu.Unlock()
		err = tr.WaitInput(want)
		c.mu.Lock()
		switch {
		case c.tr != tr:
			return false, lneto.ErrBadState // Reset meanwhile.
		case c.rec != nil:
			return false, nil // Another reader received a record meanwhile.
		case err == io.EOF:
			return false, io.ErrUnexpectedEOF // Only close_notify ends the stream, RFC 8446 6.1.
		case err != nil:
			return false, err
		}
	}
}

// release wipes the record app viewed and discards it from transport. Called holding mu.
func (c *Conn) release() {
	if c.rec == nil || c.stale() {
		return
	}
	clear(c.rec)
	c.tr.ReadDiscard(len(c.rec))
	c.rec, c.app = nil, nil
}

// stale reports whether transport was reset or if records in buffer were wiped. Called holding mu.
func (c *Conn) stale() bool {
	if c.rec == nil || c.tr.IsValid() {
		return false
	}
	c.rec, c.app = nil, nil
	return true
}

// flush writes every record h owes to tr: the flight, a KeyUpdate, an alert. Called holding wmu.
func (c *Conn) flush() error {
	for {
		c.mu.Lock()
		n, err := c.h.Send(c.sbuf)
		c.mu.Unlock()
		if n > 0 {
			if werr := c.write(c.sbuf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil || n == 0 {
			return err
		}
	}
}

// write writes records b to tr. A failure is kept: a partial record broke the stream. Called holding wmu.
func (c *Conn) write(b []byte) error {
	if c.werr != nil {
		return c.werr
	} else if len(b) == 0 {
		return nil
	}
	_, c.werr = c.tr.Write(b)
	return c.werr
}

// sendOwed writes the alert of a failure that ended a read with err.
func (c *Conn) sendOwed(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	_, side, _ := c.h.ErrReason()
	c.mu.Unlock()
	if side != SideSent {
		return
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.tr != nil {
		c.flush()
	}
}
