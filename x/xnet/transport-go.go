package xnet

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

var _ lneto.ReaderBuffered = (*TransportGo)(nil) // Compile time check of interface implementation.

// TransportGo has a [net.Conn], i.e. one of the operating system's, carry protocols that handle what they receive in place.
// It is the Transport of packages rtsp and tlsauto, as [tcp.ConnHandle] is on a stack of ours, and adds to conn just the buffer.
//
// A single goroutine may receive, with WaitInput and the methods of [lneto.ReaderBuffered]. The others, less Reset, are as safe for
// concurrent use as those of conn. The zero value is closed.
type TransportGo struct {
	conn net.Conn
	gen  atomic.Uint32
	in   internal.Ring
}

// Reset has tr carry conn, its own from then on, and receive in rxBuf, lent to it until the next Reset. Who used tr before must be
// done with it: no method may be running. The previous conn is not closed.
func (tr *TransportGo) Reset(conn net.Conn, rxBuf []byte) error {
	if conn == nil || len(rxBuf) == 0 {
		return lneto.ErrInvalidConfig
	}
	tr.gen.Add(1)
	tr.conn = conn
	tr.in = internal.Ring{Buf: rxBuf}
	return nil
}

// Generation returns a number that changes with each Reset, along with the counter it is of.
func (tr *TransportGo) Generation() (initial uint32, current *atomic.Uint32) {
	return tr.gen.Load(), &tr.gen
}

// WaitInput blocks until n bytes are buffered. Errors:
//   - [io.EOF] if the peer closed the connection before.
//   - [lneto.ErrBufferFull] if n is more than fit.
//   - [os.ErrDeadlineExceeded] or [net.ErrClosed], never wrapped, or else that of the [net.Conn].
func (tr *TransportGo) WaitInput(n int) error {
	if tr.conn == nil {
		return net.ErrClosed
	} else if n > tr.in.Size() {
		return lneto.ErrBufferFull
	}
	if tr.in.IsEmpty() {
		tr.in.Reset() // The less it wraps around the less there is to linearize.
	}
	for reads := 0; tr.in.Buffered() < n; reads++ {
		m, err := tr.conn.Read(tr.free())
		if m > 0 {
			tr.in.Commit(m)
			reads = 0
		} else if err != nil {
			return unwrapGo(err)
		} else if reads > 100 {
			return io.ErrNoProgress
		}
	}
	return nil
}

// free returns the contiguous memory that follows what is buffered, where the ring has its next write begin.
func (tr *TransportGo) free() []byte {
	in := &tr.in
	switch {
	case in.End == 0:
		return in.Buf[in.Off:]
	case in.End == len(in.Buf):
		return in.Buf[:in.Off]
	case in.End <= in.Off:
		return in.Buf[in.End:in.Off]
	}
	return in.Buf[in.End:]
}

// unwrapGo returns the errors that protocols compare to without what [net.OpError] adds.
func unwrapGo(err error) error {
	for _, target := range [...]error{net.ErrClosed, os.ErrDeadlineExceeded} {
		if errors.Is(err, target) {
			return target
		}
	}
	return err
}

// BufferedData implements [lneto.ReaderBuffered].
func (tr *TransportGo) BufferedData() (data0, data1 []byte, err error) { return tr.in.BufferedData() }

// ReadDiscard implements [lneto.ReaderBuffered].
func (tr *TransportGo) ReadDiscard(n int) (int, error) { return tr.in.ReadDiscard(n) }

// LinearizeInput implements [lneto.ReaderBuffered].
func (tr *TransportGo) LinearizeInput() bool { return tr.in.LinearizeInput() }

// SizeInput implements [lneto.ReaderBuffered].
func (tr *TransportGo) SizeInput() int { return tr.in.Size() }

// Write writes b to the connection. Errors are those of WaitInput.
func (tr *TransportGo) Write(b []byte) (int, error) {
	if tr.conn == nil {
		return 0, net.ErrClosed
	}
	n, err := tr.conn.Write(b)
	return n, unwrapGo(err)
}

// Close closes the connection, which ends a WaitInput or Write that is blocked.
func (tr *TransportGo) Close() error {
	if tr.conn == nil {
		return net.ErrClosed
	}
	return unwrapGo(tr.conn.Close())
}

// SetDeadline sets both deadlines.
func (tr *TransportGo) SetDeadline(t time.Time) error {
	if tr.conn == nil {
		return net.ErrClosed
	}
	return unwrapGo(tr.conn.SetDeadline(t))
}

// SetReadDeadline sets the deadline of WaitInput, also if it is blocked already.
func (tr *TransportGo) SetReadDeadline(t time.Time) error {
	if tr.conn == nil {
		return net.ErrClosed
	}
	return unwrapGo(tr.conn.SetReadDeadline(t))
}

// SetWriteDeadline sets the deadline of Write, also if it is blocked already.
func (tr *TransportGo) SetWriteDeadline(t time.Time) error {
	if tr.conn == nil {
		return net.ErrClosed
	}
	return unwrapGo(tr.conn.SetWriteDeadline(t))
}
