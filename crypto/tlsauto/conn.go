package tlsauto

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// Transport is the reliable stream Conn runs over, i.e. tcp.Conn. Records are decrypted in place
// in its receive buffer: Conn must be its only reader. Transports are owned by the Conn until [Conn.Reset].
// Bound to one connection: once its generation moves on every method fails, checked atomically with what it does.
type Transport interface {
	lneto.ReaderBuffered
	// Generation returns the generation of the connection Transport is bound to and the counter that moves on
	// when it is reset, i.e. tcp's handle. Views from BufferedData are invalid once current.Load() != initial.
	// current is read-only, never nil; initial never changes.

	// Genera
	Generation() (initial uint32, current *atomic.Uint32)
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
	// Recv handles the record at b's start in place: app is a view of b[:n], which Conn wipes once
	// read; Recv clears any other record itself.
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

// Conn is a concurrency-safe TLS 1.3 connection over a [Transport]. Received records are decrypted
// and read in place in the [Transport.BufferedData] buffers; Conn adds only sendBuf.
type Conn struct {
	mu  sync.Mutex // Guards h, rec and app. Never held while blocked on tr.
	wmu sync.Mutex // Serializes writers so records reach transport in sealed order. Taken before mu.
	// hmu serializes handshake drivers: held while waiting on the peer, which wmu is not, so Close
	// and Reset never wait on the peer. Taken before wmu; BufferedData only tries it, holding mu.
	hmu sync.Mutex
	h   Handler
	// Transport set by Open and cleared by Reset only, holding both locks.
	// Conn methods will often receive this transport in spite of it being a field to omit nil-check and instead rely on [Transport.Generation] method.
	// Owned by Conn until [Conn.Reset].
	_tr Transport
	// _tr's generation, validated by Open and set with _tr: stale checks snapshots against it, never
	// trusting _tr to report it again. genCounter is nil while no transport is bound.
	gen        uint32
	genCounter *atomic.Uint32

	sbuf []byte // sendBuf of Configure. Owned by this Conn.
	rec  []byte // Record in tr's buffer app views; wiped and discarded once app is read. Owned by [Transport].
	app  []byte // View of unread plaintext of rec. Owned by [Transport].
	werr error  // A failed tr.Write left a partial record on the wire: writes fail until Reset.
}

// Reset wipes state of Conn and Handler and zeroes used [Transport] buffers.
// Reset MUST be called before reusing Transport and Conn. A Transport reset under Conn is not written to: its memory may be another connection's.
// Reset waits on a Write blocked in the Transport: a past write deadline unblocks it. Calls waiting
// on the peer end: Reset sets a past read deadline on the Transport.
func (c *Conn) Reset() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseRecord(c._tr)
	if c.isStale(c._tr) == nil {
		// Handshake may be holding hmu and waiting on peer, so ensure transport terminates.
		c._tr.SetReadDeadline(time.Unix(1, 0))
	}
	if c.h != nil {
		c.h.Reset()
	}
	c._tr, c.rec, c.app = nil, nil, nil
	c.gen, c.genCounter = 0, nil
	clear(c.sbuf)
	c.werr = nil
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
	case c._tr != nil:
		// Transport still held, need Reset.
		return lneto.ErrBadState
	case h == nil || h.MinSendBuffer() == 0 || h.MinRecvBuffer() == 0:
		return lneto.ErrInvalidConfig
	case len(sendBuf) < h.MinSendBuffer():
		return lneto.ErrShortBuffer
	}
	c.h, c.sbuf = h, sendBuf
	return nil
}

// Open binds transport and writes first flight ClientHello to it.
// After this call the transport is owned by Conn and must not be reused until [Conn.Reset].
func (c *Conn) Open(tr Transport) (err error) {
	if tr == nil {
		return lneto.ErrInvalidConfig
	}
	// Pool should keep Transport from being collected during Open.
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

// Handshake completes the handshake, which Read, Write and WaitInput do on their first call.
func (c *Conn) Handshake() error {
	return c.handshake(c.transport())
}

func (c *Conn) handshake(tr Transport) error {
	c.mu.Lock()
	open, done := tr != nil, tr != nil && c.h.HandshakeDone()
	c.mu.Unlock()
	if done {
		return nil
	} else if !open {
		return lneto.ErrBadState
	}

	c.hmu.Lock() // Writers wait on the handshake; a second caller finds it done.
	defer c.hmu.Unlock()
	c.wmu.Lock() // Released while waiting on the peer in recv.
	defer c.wmu.Unlock()
	for {
		if err := c.flush(tr); err != nil {
			return err
		}
		c.mu.Lock()
		err := c.isStale(tr)
		switch {
		case err != nil:
		case c.h.HandshakeDone():
			c.mu.Unlock()
			return nil
		case c.rec != nil:
			err = lneto.ErrBadState // Application data before the handshake's end.
		default:
			_, err = c.recv(tr, true, true)
		}
		c.mu.Unlock()
		if err != nil {
			c.sendOwed(tr, true)
			return err
		}
	}
}

// Close owes the peer close_notify, writes it and closes the Transport, which for tcp.Conn is a
// half-close too: Read goes on until the peer's close_notify. An alert owed is written all the same.
// Close waits on a Write blocked in the Transport, as tcp.Conn's does: a past write deadline unblocks it.
func (c *Conn) Close() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	tr := c._tr
	if err := c.isStale(tr); err != nil {
		c.mu.Unlock()
		return err
	}
	err := c.h.Close()
	c.mu.Unlock()
	if ferr := c.flush(tr); err == nil {
		err = ferr
	}
	if cerr := tr.Close(); err == nil {
		err = cerr
	}
	return err
}

// Read reads plaintext into p, completing the handshake first. It returns io.EOF after the peer's
// close_notify, io.ErrUnexpectedEOF when the Transport ends before it and [net.ErrClosed] once it is reset.
func (c *Conn) Read(p []byte) (n int, err error) {
	if err = c.Handshake(); err != nil || len(p) == 0 {
		return 0, err
	}
	c.mu.Lock()
	tr := c._tr
	if err = c.isStale(tr); err == nil {
		err = c.fill(tr, true)
	}
	if err == nil {
		n = copy(p, c.app)
		if err = c.isStale(tr); err != nil {
			clear(p[:n]) // Copied from memory reused by another connection.
			n = 0
		} else {
			c.app = c.app[n:]
			if len(c.app) == 0 {
				c.releaseRecord(tr) // Plaintext wiped and room freed at once.
			}
		}
	}
	c.mu.Unlock()
	if err != nil {
		c.sendOwed(tr, false)
	}
	return n, err
}

// BufferedData returns the unread plaintext of the record received, handling buffered records
// without blocking when there is none. Implements [lneto.ReaderBuffered]. None while Handshake runs.
// A Transport reset under the view changes it: act on it once ReadDiscard returns nil.
func (c *Conn) BufferedData() (data0, data1 []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tr := c._tr
	if tr == nil {
		return nil, nil, lneto.ErrBadState
	} else if !c.h.HandshakeDone() {
		// A record handled here would leave a running Handshake waiting on it. Holding mu, none starts until return.
		if !c.hmu.TryLock() {
			return nil, nil, c.isStale(tr)
		}
		c.hmu.Unlock()
	}
	if err = c.fill(tr, false); err == nil {
		err = c.isStale(tr)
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
	tr := c._tr
	if err := c.isStale(tr); err != nil {
		return 0, err
	}
	n = min(n, len(c.app))
	c.app = c.app[n:]
	if len(c.app) == 0 {
		c.releaseRecord(tr)
	}
	return n, nil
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
	tr := c._tr
	err := c.isStale(tr)
	if err == nil {
		err = c.fill(tr, true)
	}
	if err == nil {
		err = c.isStale(tr)
	}
	if err == nil && len(c.app) < n {
		err = lneto.ErrShortBuffer
	}
	c.mu.Unlock()
	if err != nil && err != lneto.ErrShortBuffer {
		c.sendOwed(tr, false)
	}
	return err
}

// fill has app view plaintext, handling records until one carries application data or, unless
// wait, until transport holds no whole record. Called holding mu.
func (c *Conn) fill(tr Transport, wait bool) error {
	for len(c.app) == 0 {
		c.releaseRecord(tr)
		handled, err := c.recv(tr, wait, false)
		if err != nil || !handled && !wait {
			return err
		}
	}
	return nil
}

// recv handles tr's next record, left in transport for app to view when it is application data, waiting
// for it whole when wait. Called holding mu with no record held; mu is released while transport blocks,
// and wmu too when wlocked: Close and Reset need not wait on the peer.
func (c *Conn) recv(tr Transport, wait, wlocked bool) (handled bool, err error) {
	for {
		d0, d1, _ := tr.BufferedData() // Its error is WaitInput's to report: rings return io.EOF when empty.
		if err := c.isStale(tr); err != nil {
			return false, err // Checked right before Recv decrypts d0 in place too, narrowing a write to reused memory.
		}
		n, app, err := c.h.Recv(d0)
		if c.isStale(tr) != nil {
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
		if wlocked {
			c.wmu.Unlock()
		}
		err = tr.WaitInput(want)
		if wlocked {
			c.wmu.Lock() // Taken before mu.
		}
		c.mu.Lock()
		serr := c.isStale(tr)
		switch {
		case serr != nil:
			err = serr // Conn or tr reset meanwhile: rec, if any, is another Open's.
		case c.rec != nil:
			return false, nil // Another reader received a record meanwhile.
		case err == io.EOF:
			err = io.ErrUnexpectedEOF // Only close_notify ends the stream, RFC 8446 6.1.
		}
		if err != nil {
			return false, err
		}
	}
}

// releaseRecord wipes the record app viewed and discards it from transport. Called holding mu.
func (c *Conn) releaseRecord(tr Transport) {
	if c.rec == nil || c.isStale(tr) != nil {
		return
	}
	clear(c.rec)
	tr.ReadDiscard(len(c.rec))
	c.rec, c.app = nil, nil
}

// isStale reports why the transport snapshot currentTr no longer backs c: [lneto.ErrBadState] once
// Conn was Reset, [net.ErrClosed] once currentTr was. Views of a reset transport are dropped
// unwiped: their memory may be another connection's. Called holding mu.
func (c *Conn) isStale(currentTr Transport) error {
	if currentTr == nil || c.genCounter == nil {
		return lneto.ErrBadState // Not bound.
	}
	start, current := currentTr.Generation()
	if start != c.gen || current != c.genCounter {
		// Snapshot from before a Reset, possibly over the same reused connection: rec and app, if any, are another Open's.
		return lneto.ErrBadState
	} else if start != current.Load() {
		c.rec, c.app = nil, nil
		return net.ErrClosed
	}
	return nil
}

// Write seals p into records of up to len(sendBuf) and writes them to the Transport, completing
// the handshake first. A failed Transport write fails every later Write.
func (c *Conn) Write(p []byte) (n int, err error) {
	if err = c.Handshake(); err == io.EOF {
		return 0, net.ErrClosed // Session closed: io.EOF is a read's clean end, never a write's.
	} else if err != nil {
		return 0, err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	tr := c.transport()
	if tr == nil {
		return 0, lneto.ErrBadState
	} else if c.werr != nil {
		return 0, c.werr
	}
	for {
		c.mu.Lock()
		m, np, err := c.h.Seal(c.sbuf, p[n:])
		c.mu.Unlock()
		if err != nil {
			c.sendOwed(tr, true)
			return n, err
		} else if m == 0 {
			return n, nil
		} else if err = c.write(tr, c.sbuf[:m]); err != nil {
			return n, err
		}
		n += np
	}
}

// flush writes every record h owes to tr: the flight, a KeyUpdate, an alert. Called holding wmu.
func (c *Conn) flush(tr Transport) error {
	for {
		c.mu.Lock()
		err := c.isStale(tr) // tr may be a snapshot from before a Reset: what h owes is not its.
		var n int
		if err == nil {
			n, err = c.h.Send(c.sbuf)
		}
		c.mu.Unlock()
		if n > 0 {
			if werr := c.write(tr, c.sbuf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil || n == 0 {
			return err
		}
	}
}

// write writes records b to tr. A failure is kept: a partial record broke the stream. Called holding wmu.
func (c *Conn) write(tr Transport, b []byte) error {
	if c.werr != nil {
		return c.werr
	} else if len(b) == 0 {
		return nil
	}
	_, c.werr = tr.Write(b)
	return c.werr
}

// sendOwed checks [Handler.ErrReason] after a failure and flushes the alert owed. wlocked when caller holds wmu.
func (c *Conn) sendOwed(tr Transport, wlocked bool) {
	c.mu.Lock()
	_, side, _ := c.h.ErrReason()
	c.mu.Unlock()
	if side != SideSent {
		return
	}
	if !wlocked {
		c.wmu.Lock()
	}
	c.flush(tr)
	if !wlocked {
		c.wmu.Unlock()
	}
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
	tr := c._tr
	c.mu.Unlock()
	return tr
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
