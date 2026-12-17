package websocket

import (
	"hash"
	"io"
	"net"
	"sync"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
)

// Transport is the reliable stream a [Conn] runs over, i.e. tcp.Conn, tlsauto.Conn or a [net.Conn].
// Owned by the Conn it opened until [Conn.Reset]: nothing else may read from or write to it.
type Transport interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Conn is a concurrency-safe websocket connection over a [Transport], of either side. Messages of any length go through the
// memory of [Conn.Configure], or straight into that of the caller if reading more at once: Conn allocates none.
//
// Conn automatically takes care of incoming Ping and Close frames during NextMessage, Read and ReadMessage. Have one goroutine
// call these at all times, or else the peer gets no answer and [Conn.PingDone] learns of none. Others can write meanwhile.
// Calls block on the Transport as long as its deadlines let them. Reading can too on writing an answer: set a write deadline
// for peers that may not be reading, i.e. one blocked on answering a ping of ours.
type Conn struct {
	rmu sync.Mutex // Serializes readers. Held while blocked on tr. Taken before the others.
	wmu sync.Mutex // Serializes writers so frames reach tr in the order made. Held while blocked on tr. Taken before mu.
	mu  sync.Mutex // Guards h and werr. Never held while blocked on tr.
	h   Handler
	tr  Transport // Set holding all locks: hold any to read it. Nil if not open.

	rbuf     []byte    // rxBuf of Configure. Guarded by rmu as the fields below.
	off, end int       // rbuf[off:end] was received and is yet to be handled.
	app      []byte    // Unread data of the message being read: view of rbuf.
	op       FrameType // Type of the message being read, FrameContinuation if none.
	done     bool      // app is the last of the message.

	sbuf []byte // sendBuf of Configure. Guarded by wmu.
	// Writes fail with werr until Reset: a failed tr.Write may have left part of a frame on the wire, or
	// [net.ErrClosed] once closed.
	werr error
}

// Configure sets the memory c works with, which [Conn.Reset] keeps. Both buffers are of [MinBufferSize] at least. Larger ones make
// for less calls to the Transport and, in the case of sendBuf, less frames per message. Reads into len(rxBuf) bytes or more
// get large frames from the Transport directly, for which a small rxBuf does as well. sendBuf must hold a client's
// request in [Conn.OpenClient]. Valid unless open.
func (c *Conn) Configure(rxBuf, sendBuf []byte, cfg Config) error {
	if c.isOpen() {
		return lneto.ErrBadState
	}
	c.lockAll()
	defer c.unlockAll()
	if c.tr != nil {
		return lneto.ErrBadState
	} else if len(rxBuf) < MinBufferSize || len(sendBuf) < MinBufferSize {
		return lneto.ErrShortBuffer
	}
	c.rbuf, c.sbuf = rxBuf, sendBuf
	return c.h.Configure(cfg)
}

// isOpen is to be checked before locking to open c, or else that waits for as long as a reader or writer is blocked on the Transport.
func (c *Conn) isOpen() bool { return c.transport() != nil }

func (c *Conn) lockAll() {
	c.rmu.Lock()
	c.wmu.Lock()
	c.mu.Lock()
}

func (c *Conn) unlockAll() {
	c.mu.Unlock()
	c.wmu.Unlock()
	c.rmu.Unlock()
}

// Reset drops the Transport without closing it and readies c to open another. Calls blocked on the Transport
// end: Reset sets a past deadline on it.
func (c *Conn) Reset() {
	if tr := c.transport(); tr != nil {
		tr.SetDeadline(time.Unix(1, 0))
	}
	c.lockAll()
	defer c.unlockAll()
	c.reset()
}

// reset is called holding all locks.
func (c *Conn) reset() {
	c.h.Reset()
	c.tr, c.werr = nil, nil
	c.app, c.op, c.done = nil, FrameContinuation, false
	c.off, c.end = 0, 0
}

// open is called holding rmu and wmu.
func (c *Conn) open(tr Transport, role Role) error {
	if tr == nil || c.rbuf == nil {
		return lneto.ErrInvalidConfig
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.h.Open(role); err != nil {
		return err
	}
	c.tr = tr
	return nil
}

// OpenServer has c be the server of a connection already switched to the websocket protocol. httphi.Exchange.AcceptWebsocket does both.
// [lneto.ErrBadState] if c is open and [lneto.ErrInvalidConfig] if not configured.
func (c *Conn) OpenServer(tr Transport) error {
	if c.isOpen() {
		return lneto.ErrBadState
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.open(tr, RoleServer)
}

// OpenClient completes a websocket handshake with the server tr is connected to. Set a deadline on tr to bound it.
//
// hdr is the request to make, which needs its request target and Host set. Any other field, i.e. Origin or Authorization, goes along.
// hdr holds the response when OpenClient returns, none if it could not be read, in the memory it has: it is not made to grow.
// The caller is to check the Sec-WebSocket-Protocol in it if it offered any. sha1 is a SHA-1 hash, not kept.
//
// The caller is left to close tr on error. [lneto.ErrConnRefused] if the server answered anything other than a
// websocket connection. See [ValidateResponse] for more.
func (c *Conn) OpenClient(tr Transport, hdr *httpraw.HeaderV1, sha1 hash.Hash) error {
	if c.isOpen() {
		return lneto.ErrBadState
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	err := c.open(tr, RoleClient)
	if err != nil {
		return err
	} else if err = c.handshake(hdr, sha1); err != nil {
		c.mu.Lock()
		c.reset()
		c.mu.Unlock()
	}
	return err
}

// handshake is called holding rmu and wmu.
func (c *Conn) handshake(hdr *httpraw.HeaderV1, sha1 hash.Hash) error {
	nonce := (*[sizeNonce]byte)(c.sbuf)
	n, err := c.h.entropy(nonce[:])
	if err != nil {
		return err
	} else if n != len(nonce) {
		return lneto.ErrMismatchLen
	} else if err = StageRequest(hdr, nonce); err != nil {
		return err
	}
	acceptKey := httpraw.AppendWebsocketAccept(c.rbuf[:0], hdr.Get(headerKey), sha1) // Kept in rbuf until there is something to receive in it.
	offered := hdr.GetFold(headerProtocol) != nil
	req, err := hdr.AppendRequest(c.sbuf[:0:len(c.sbuf)])
	if err != nil {
		return err
	} else if len(req) > len(c.sbuf) {
		return lneto.ErrShortBuffer
	} else if _, err = c.tr.Write(req); err != nil {
		return err
	}
	hdr.Reset(nil, 0)
	for needMore := true; needMore; {
		// What follows the response was all received by the last read, so limiting it has rbuf fit that.
		limit := min(hdr.BufferFree(), len(c.rbuf))
		if limit == 0 {
			return httpraw.ErrBufferExhausted
		}
		n, err = hdr.ReadFromLimited(c.tr, limit)
		if err = readError(n, err); err != nil {
			return err
		}
		const asResponse = true
		needMore, err = hdr.TryParse(asResponse)
		if err != nil && !needMore {
			return err
		}
	}
	if err = ValidateResponse(hdr, acceptKey); err != nil {
		return err
	} else if !offered && hdr.GetFold(headerProtocol) != nil {
		return lneto.ErrUnsupported
	}
	surplus, err := hdr.Body()
	c.end = copy(c.rbuf, surplus)
	return err
}

// readError returns the error of a read of n bytes, nil if it can be told by the next one.
func readError(n int, err error) error {
	switch {
	case n > 0:
		return nil
	case err == nil:
		return io.ErrNoProgress
	case err == io.EOF:
		return io.ErrUnexpectedEOF // Only a Close frame ends the connection.
	}
	return err
}

// NextMessage waits for the next message and returns its type, [FrameText] or [FrameBinary], for it to be read with [Conn.Read].
// What was not read of the last one is dropped. Errors, of all methods that read messages:
//   - [io.EOF] once the peer sent a Close frame, which was answered if need be. See [Conn.CloseStatus].
//   - [StatusCode] once the peer broke the protocol, which it was told.
//   - [io.ErrUnexpectedEOF] if the Transport ended without a Close frame. Its other errors are returned as is.
//   - [lneto.ErrBadState] if not open.
func (c *Conn) NextMessage() (FrameType, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.nextMessage()
}

// nextMessage is called holding rmu.
func (c *Conn) nextMessage() (FrameType, error) {
	for c.op != FrameContinuation && !c.done {
		if err := c.recv(); err != nil {
			return FrameContinuation, err
		}
	}
	c.app, c.op, c.done = nil, FrameContinuation, false
	err := c.recv()
	return c.op, err
}

// Read reads the message last returned by [Conn.NextMessage], [io.EOF] being its end. It is [io.ErrUnexpectedEOF] if
// the peer sent a Close frame before that and [lneto.ErrBadState] before the first message.
func (c *Conn) Read(p []byte) (n int, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	return c.read(p)
}

// read is [Conn.Read] for callers holding rmu. If p is empty and err nil there is more of the message to read.
func (c *Conn) read(p []byte) (n int, err error) {
	// What is left of a frame was not received yet, so it can skip rbuf. Not if that gets less than reading ahead does.
	direct := min(uint64(len(p)), c.h.rx.PayloadLength) // rx changes only holding rmu.
	if direct > 0 && direct >= uint64(len(c.rbuf)) && len(c.app) == 0 {
		n, err = c.tr.Read(p[:direct])
		if err = readError(n, err); err != nil {
			return 0, err
		}
		c.mu.Lock()
		_, _, _, c.done, err = c.h.Recv(p[:n])
		c.mu.Unlock()
		return n, err
	} else if err = c.fill(); err != nil {
		return 0, err
	}
	n = copy(p, c.app)
	c.app = c.app[n:]
	return n, nil
}

// ReadMessage reads the next message into dst, as NextMessage and Read do. On error dst[:n] is what was received of it and
// Read goes on from there if op is set, i.e. on [lneto.ErrShortBuffer] if dst can not hold it.
func (c *Conn) ReadMessage(dst []byte) (n int, op FrameType, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	op, err = c.nextMessage()
	if err != nil {
		return 0, op, err
	}
	for {
		m, err := c.read(dst[n:])
		n += m
		if err == io.EOF {
			return n, op, nil
		} else if err == nil && m == 0 {
			err = lneto.ErrShortBuffer
		}
		if err != nil {
			return n, op, err
		}
	}
}

// fill has app view unread data of the message being read, io.EOF if there is none left. Called holding rmu.
func (c *Conn) fill() error {
	for len(c.app) == 0 {
		if c.op == FrameContinuation {
			return lneto.ErrBadState
		} else if c.done {
			return io.EOF
		} else if err := c.recv(); err == io.EOF {
			return io.ErrUnexpectedEOF // io.EOF is the end of a message here.
		} else if err != nil {
			return err
		}
	}
	return nil
}

// recv has app, op and done be the next data received, which may be empty, handling control frames meanwhile.
// Called holding rmu with app read or to be dropped.
func (c *Conn) recv() error {
	c.app = nil // Views rbuf, overwritten below.
	for {
		c.mu.Lock()
		n, app, op, done, err := c.h.Recv(c.rbuf[c.off:c.end])
		owes := c.h.owes()
		c.mu.Unlock()
		c.off += n
		if owes {
			c.sendOwed() // Failing to is for writers to tell: there may be more to read.
		}
		if err != nil {
			return err
		} else if n > 0 && op != FrameContinuation {
			c.app, c.op, c.done = app, op, done
			return nil
		} else if n > 0 {
			continue
		}
		// What remains is part of a header or control frame, which rbuf fits whole.
		c.off, c.end = 0, copy(c.rbuf, c.rbuf[c.off:c.end])
		n, err = c.tr.Read(c.rbuf[c.end:])
		if err = readError(n, err); err != nil {
			return err
		}
		c.end += n
	}
}

// WriteMessage writes p as a whole message, either [FrameText] or [FrameBinary]. p is not modified. It is sent in
// fragments if it does not fit the send buffer. Errors, of all methods that write:
//   - [net.ErrClosed] after a Close frame was sent or received.
//   - [StatusCode] once the peer broke the protocol.
//   - The error of the Transport if a write to it failed, now or before, since it may have left part of a frame.
//   - The error of [Config] Entropy, from then on too if part of p was sent.
//   - [lneto.ErrBadState] if not open.
func (c *Conn) WriteMessage(op FrameType, p []byte) error {
	const fin = true
	return c.WriteFragment(op, p, fin)
}

// WriteFragment writes p as part of a message which goes on with the next call, of same op, until one with fin set.
// Only control frames may be sent in between: there can not be other goroutines writing messages meanwhile.
func (c *Conn) WriteFragment(op FrameType, p []byte, fin bool) error {
	c.wmu.Lock()
	defer c.unlockWrite()
	for sent := false; ; sent = true {
		var n, np int
		err := c.flush()
		c.mu.Lock()
		if err == nil {
			n, np, err = c.h.Seal(c.sbuf, p, op, fin)
		}
		if err != nil && sent && c.h.sendable() == nil {
			c.werr = err // The next message would go on with this one.
		}
		c.mu.Unlock()
		if err != nil {
			return err
		} else if err = c.write(c.sbuf[:n]); err != nil {
			return err
		}
		p = p[np:]
		if len(p) == 0 {
			return nil
		}
	}
}

// Ping sends a ping to the peer. key is for [Conn.PingDone] to tell when its answer is received.
// Waits for no other writer: if there is one it sends the ping after its current frame.
func (c *Conn) Ping() (key uint32, err error) {
	c.mu.Lock()
	err = c.werr
	if err == nil {
		key, err = c.h.PingStart()
	}
	c.mu.Unlock()
	if err == nil {
		err = c.sendOwed()
	}
	return key, err
}

// PingDone returns true once the peer answered the ping that Ping returned key for, or a later one.
// An error means it will not. See [Handler.PingDone].
func (c *Conn) PingDone(key uint32) (done bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.h.PingDone(key)
}

// CloseWrite sends a Close frame, after which c writes nothing more. Does not attempt to close the Transport: messages can be
// read until the peer's answer, when [Conn.NextMessage] returns [io.EOF]. [net.ErrClosed] if one was sent already,
// which also happens on receiving the peer's. See [Handler.Close] for arguments.
func (c *Conn) CloseWrite(status StatusCode, reason string) error {
	c.wmu.Lock()
	defer c.unlockWrite()
	return c.closeWrite(status, reason)
}

// closeWrite is called holding wmu.
func (c *Conn) closeWrite(status StatusCode, reason string) (err error) {
	var n int
	c.mu.Lock()
	err = c.werr
	if err == nil {
		n, err = c.h.Close(c.sbuf, status, reason)
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.write(c.sbuf[:n])
}

// Close closes the Transport, sending a Close frame with [StatusNormalClosure] first if none was. To have the peer read all that
// was written to it call [Conn.CloseWrite] and wait for its Close frame before.
// Close waits on a write blocked in the Transport: a past write deadline unblocks it.
func (c *Conn) Close() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.tr == nil {
		return lneto.ErrBadState
	}
	err := c.closeWrite(StatusNormalClosure, "")
	if err == net.ErrClosed {
		err = nil // Close frame sent before.
	}
	c.mu.Lock()
	c.werr = net.ErrClosed
	c.mu.Unlock()
	if cerr := c.tr.Close(); cerr != nil {
		err = cerr
	}
	return err
}

// CloseStatus returns the status of the Close frame received and appends its reason to dst. See [Handler.CloseStatus].
func (c *Conn) CloseStatus(dst []byte) (status StatusCode, reason []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	status, reason = c.h.CloseStatus()
	return status, append(dst, reason...)
}

// Err returns the error that writing a message would fail with, nil while c is open and able to. See [Conn.WriteMessage].
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.werr != nil {
		return c.werr
	}
	return c.h.sendable()
}

// unlockWrite unlocks wmu and sends control frames that became owed while it was held.
func (c *Conn) unlockWrite() {
	c.wmu.Unlock()
	c.sendOwed()
}

// sendOwed sends the control frames owed to the peer unless another goroutine is writing, which then does so: every holder
// of wmu calls sendOwed after. Waiting for it instead could have the reader wait on a peer that waits on the reader.
func (c *Conn) sendOwed() (err error) {
	for err == nil && c.owes() && c.wmu.TryLock() {
		err = c.flush()
		c.wmu.Unlock()
	}
	return err
}

func (c *Conn) owes() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.werr == nil && c.h.owes()
}

// flush writes the control frames owed to the peer. Called holding wmu.
func (c *Conn) flush() error {
	for {
		var n int
		c.mu.Lock()
		err := c.werr
		if err == nil {
			n, err = c.h.Send(c.sbuf)
		}
		c.mu.Unlock()
		if err != nil || n == 0 {
			return err
		} else if err = c.write(c.sbuf[:n]); err != nil {
			return err
		}
	}
}

// write writes frames to the Transport. Called holding wmu.
func (c *Conn) write(b []byte) error {
	_, err := c.tr.Write(b)
	if err != nil {
		c.mu.Lock()
		c.werr = err
		c.mu.Unlock()
	}
	return err
}

func (c *Conn) transport() Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tr
}

// SetDeadline sets the read and write deadlines of the Transport.
func (c *Conn) SetDeadline(t time.Time) error {
	if tr := c.transport(); tr != nil {
		return tr.SetDeadline(t)
	}
	return lneto.ErrBadState
}

// SetReadDeadline sets the deadline to receive from the Transport, after which reading can go on where it was with a later one.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if tr := c.transport(); tr != nil {
		return tr.SetReadDeadline(t)
	}
	return lneto.ErrBadState
}

// SetWriteDeadline sets the deadline to write to the Transport. A write that fails because of it ends writing for good.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if tr := c.transport(); tr != nil {
		return tr.SetWriteDeadline(t)
	}
	return lneto.ErrBadState
}
