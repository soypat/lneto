package tlsauto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/tcp"
)

var errTestWrite = errors.New("test: transport write failed")

// foreign fills a recycled transport's buffer: another connection's bytes.
const foreign = 0xee

// testTransport is a Transport over a fixed ring which WaitInput fills from src, at most chunk
// bytes a read when chunk > 0. It locks like tcp.Conn.
type testTransport struct {
	mu     sync.Mutex
	ring   internal.Ring
	src    io.Reader // What the peer sent.
	w      io.Writer // Where Conn's records go.
	chunk  int
	tmp    []byte
	closed bool
	closeW func() error // Close calls it when set, i.e. TCPConn.CloseWrite.
	// gen moves on when tr's connection is reset, i.e. tcp.Conn's handle: transports over one
	// reused connection share it. tr is reset, failing like a stale tcp.ConnHandle, once it left initial.
	gen     *atomic.Uint32
	initial uint32
	// recycleOnView recycles tr once BufferedData handed out a non-empty view.
	recycleOnView bool
	// onInput runs once WaitInput took input, before it checks it: another reader getting in first.
	onInput func()
}

var (
	_ Transport = (*testTransport)(nil) // compile-time check of interface implementation.
	_ Transport = tcp.ConnHandle{}      // Conn runs over tcp.
)

// newTestTransport returns a transport of size bytes whose first byte received lands skewEnd
// bytes before the ring's end, at its start when 0.
func newTestTransport(size, skewEnd int, src io.Reader, w io.Writer) *testTransport {
	tr := &testTransport{ring: internal.Ring{Buf: make([]byte, size)}, src: src, w: w, tmp: make([]byte, size), gen: new(atomic.Uint32)}
	if skewEnd > 0 {
		tr.ring.Write(make([]byte, size-skewEnd))
		tr.ring.ReadDiscard(size - skewEnd)
	}
	return tr
}

// recycle resets tr's connection and has another reuse its buffer, under any view Conn holds. Called holding mu.
func (tr *testTransport) recycle() {
	tr.gen.Add(1)
	for i := range tr.ring.Buf {
		tr.ring.Buf[i] = foreign
	}
}

// isReset reports whether tr's connection was reset since tr was made.
func (tr *testTransport) isReset() bool { return tr.gen.Load() != tr.initial }

func (tr *testTransport) Generation() (initial uint32, current *atomic.Uint32) {
	return tr.initial, tr.gen
}

// untrackedTransport hides its connection's generation: its reuse cannot be detected.
type untrackedTransport struct{ *testTransport }

func (untrackedTransport) Generation() (uint32, *atomic.Uint32) { return 0, nil }

func (tr *testTransport) BufferedData() (data0, data1 []byte, err error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.isReset() {
		return nil, nil, net.ErrClosed
	}
	data0, data1, err = tr.ring.BufferedData() // io.EOF when empty: Conn must not take it for the stream's end.
	if tr.recycleOnView && len(data0) > 0 {
		tr.recycle()
	}
	return data0, data1, err
}

func (tr *testTransport) ReadDiscard(n int) (int, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.isReset() {
		return 0, net.ErrClosed
	}
	return tr.ring.ReadDiscard(n)
}

func (tr *testTransport) LinearizeInput() bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return !tr.isReset() && tr.ring.LinearizeInput()
}

func (tr *testTransport) SizeInput() int { return tr.ring.Size() }

func (tr *testTransport) WaitInput(n int) error {
	if n > tr.ring.Size() {
		return lneto.ErrBufferFull
	}
	for {
		tr.mu.Lock()
		buffered, free, reset := tr.ring.Buffered(), tr.ring.Free(), tr.isReset()
		tr.mu.Unlock()
		if reset {
			return net.ErrClosed
		} else if buffered >= n {
			return nil
		}
		m := min(free, len(tr.tmp))
		if tr.chunk > 0 {
			m = min(m, tr.chunk)
		}
		k, err := tr.src.Read(tr.tmp[:m])
		tr.mu.Lock()
		if k > 0 {
			tr.ring.Write(tr.tmp[:k])
		}
		tr.mu.Unlock()
		if k > 0 && tr.onInput != nil {
			tr.onInput()
		}
		tr.mu.Lock()
		buffered = tr.ring.Buffered()
		tr.mu.Unlock()
		if err != nil && buffered < n {
			return err
		}
	}
}

func (tr *testTransport) Write(b []byte) (int, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.closed || tr.isReset() {
		return 0, net.ErrClosed
	}
	return tr.w.Write(b)
}

func (tr *testTransport) Close() error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.closed || tr.isReset() {
		return net.ErrClosed
	}
	tr.closed = true
	if tr.closeW != nil {
		return tr.closeW()
	}
	return nil
}

// SetDeadline sets src's deadlines when it has them, i.e. a net.Conn.
func (tr *testTransport) SetDeadline(t time.Time) error {
	if d, ok := tr.src.(net.Conn); ok {
		return d.SetDeadline(t)
	}
	return nil
}

func (tr *testTransport) SetReadDeadline(t time.Time) error {
	if d, ok := tr.src.(net.Conn); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (tr *testTransport) SetWriteDeadline(t time.Time) error {
	if d, ok := tr.src.(net.Conn); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

// testStream is the bytes a synchronous peer sent: once read, the read deadline passes until
// ended, then io.EOF.
type testStream struct {
	buf   []byte
	ended bool
}

func (s *testStream) Read(b []byte) (int, error) {
	if len(s.buf) == 0 {
		if s.ended {
			return 0, io.EOF
		}
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(b, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// failWriter writes half of b, then fails.
type failWriter struct{}

func (failWriter) Write(b []byte) (int, error) { return len(b) / 2, errTestWrite }

// connServer has a test server answer the ClientHello record hello, appending its records up to
// its Finished to in. The server reads the client's flight with read.
func connServer(scfg *Config, hello []byte, in *testStream) (*testServer, error) {
	server := &testServer{test: &clientTest{}, cfg: *scfg, res: testResources()}
	if err := server.common.configure(&server.cfg, server.res, false); err != nil {
		return nil, err
	} else if len(hello) < tlsraw.SizeHeaderRecord {
		return nil, fmt.Errorf("no ClientHello: % x", hello)
	}
	serverHello, err := server.hello(hello[tlsraw.SizeHeaderRecord:], make([]byte, 4096))
	if err != nil {
		return nil, err
	}
	flight, err := server.flight(make([]byte, 4096))
	if err != nil {
		return nil, err
	}
	s := serverStream{buf: make([]byte, 8192)}
	s.reset()
	s.handshake(nil, serverHello, 0, nil)
	s.handshake(&server.rk.out, flight, 0, nil)
	if err = s.e.Err(); err != nil {
		return nil, err
	} else if err = server.common.asError(server.common.appInstallOwn(&server.rk)); err != nil {
		return nil, err
	}
	in.buf = append(in.buf, s.bytes()...)
	return server, nil
}

// connPeer is a Conn over a testTransport and the test server at its other end.
type connPeer struct {
	c      Conn
	hc     HandlerClient
	tr     *testTransport
	in     testStream
	out    bytes.Buffer
	server *testServer
}

// newConnPeer opens a Conn with a SendBuf of sendBuf bytes, MinSendBuffer when 0, over a ring of
// MinRecvBuffer+extra bytes, see newTestTransport, and handshakes with a test server.
func newConnPeer(scfg *Config, sendBuf, extra, skewEnd int) (*connPeer, error) {
	p := new(connPeer)
	cfg := testConfig(nil)
	if err := p.hc.Configure(&cfg, testResources()); err != nil {
		return nil, err
	} else if err = p.c.Configure(&p.hc, make([]byte, max(sendBuf, p.hc.MinSendBuffer())), nil); err != nil {
		return nil, err
	}
	p.tr = newTestTransport(p.hc.MinRecvBuffer()+extra, skewEnd, &p.in, &p.out)
	err := p.c.Open(p.tr)
	if err != nil {
		return nil, err
	} else if p.server, err = connServer(scfg, p.out.Bytes(), &p.in); err != nil {
		return nil, err
	}
	p.out.Reset()
	if err = p.c.Handshake(); err != nil {
		return nil, fmt.Errorf("Handshake: %w", err)
	} else if err = p.server.read(p.out.Bytes()); err != nil {
		return nil, fmt.Errorf("server read flight: %w", err)
	}
	p.out.Reset()
	return p, nil
}

// send has the server seal each content as a record of ct onto the stream.
func (p *connPeer) send(ct tlsraw.ContentType, contents ...[]byte) {
	size := 0
	for _, content := range contents {
		size += len(content) + 64
	}
	s := serverStream{buf: make([]byte, size)}
	s.reset()
	for _, content := range contents {
		s.record(&p.server.rk.out, ct, content, 0)
	}
	p.in.buf = append(p.in.buf, s.bytes()...)
}

// receive has the server open every record Conn wrote, returning their application data.
func (p *connPeer) receive() ([]byte, error) {
	var got []byte
	recs := p.out.Bytes()
	for len(recs) > 0 {
		_, _, n, err := tlsraw.NextRecord(recs)
		if err != nil {
			return got, err
		}
		content, ct, err := p.server.rk.in.Open(recs[:n])
		if err != nil || ct != tlsraw.ContentTypeApplicationData {
			return got, fmt.Errorf("server Open %v: %v", ct, err)
		}
		got = append(got, content...)
		recs = recs[n:]
	}
	p.out.Reset()
	return got, nil
}

// testPattern returns n bytes no record header or zero run looks like.
func testPattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i%251) | 1
	}
	return p
}

// connOp is one Conn lifecycle operation.
type connOp uint8

const (
	cConfigure      connOp = iota + 1
	cConfigureShort        // Configure with sendBuf a byte short of MinSendBuffer.
	cConfigureBare         // Configure with an unconfigured Handler.
	cOpen                  // Open over a fresh transport.
	cOpenSmall             // Open over a transport a byte short of MinRecvBuffer.
	cOpenRecycled          // Open over a transport reset before.
	cOpenUntracked         // Open over a transport without a generation.
	cServer                // The server answers the ClientHello; Handshake.
	cServerBad             // The server sends a record of unknown content type; Handshake.
	cServerClose           // The server sends close_notify; Read.
	cHandshake             // Handshake.
	cRead                  // Read with nothing received.
	cWrite                 // Write of one byte.
	cClose                 // Close.
	cReset                 // Reset.
)

func (op connOp) String() string {
	return [...]string{cConfigure: "Configure", cConfigureShort: "ConfigureShort", cConfigureBare: "ConfigureBare",
		cOpen: "Open", cOpenSmall: "OpenSmall", cOpenRecycled: "OpenRecycled", cOpenUntracked: "OpenUntracked", cServer: "server", cServerBad: "server bad record",
		cServerClose: "server close_notify", cHandshake: "Handshake", cRead: "Read", cWrite: "Write",
		cClose: "Close", cReset: "Reset"}[op]
}

type connStep struct {
	op      connOp
	wantErr error
}

// TestConnLifecycle calls Conn operations in every state from its zero value: each returns an
// error out of state, never panics, and Reset leaves any state ready to Open again.
func TestConnLifecycle(t *testing.T) {
	bad, eof, short := lneto.ErrBadState, io.EOF, lneto.ErrShortBuffer
	unexpected, deadline, closed := tlsraw.AlertUnexpectedMessage, os.ErrDeadlineExceeded, net.ErrClosed
	tests := []struct {
		name  string
		steps []connStep
	}{
		{name: "zero value", steps: []connStep{
			{cRead, bad}, {cWrite, bad}, {cHandshake, bad}, {cClose, bad}, {cOpen, bad}, {cReset, nil},
			{cConfigure, nil}, {cOpen, nil},
		}},
		{name: "configure", steps: []connStep{
			{cConfigureShort, short}, {cConfigureBare, lneto.ErrInvalidConfig}, {cOpen, bad}, {cConfigure, nil},
			{cConfigure, nil}, {cOpenSmall, short}, {cOpen, nil}, {cOpen, bad}, {cConfigure, bad},
		}},
		{name: "untrusted transport", steps: []connStep{
			{cConfigure, nil}, {cOpenUntracked, lneto.ErrInvalidConfig}, {cOpenRecycled, closed},
			{cRead, bad}, {cOpen, nil}, {cServer, nil},
		}},
		// Writes after Close fail with net.ErrClosed like tcp.Conn's, never io.EOF, a read's clean end.
		{name: "client closes first", steps: []connStep{
			{cConfigure, nil}, {cOpen, nil}, {cServer, nil}, {cWrite, nil}, {cRead, deadline}, {cHandshake, nil},
			{cClose, nil}, {cWrite, closed}, {cClose, bad}, {cServerClose, eof}, {cRead, eof}, {cWrite, closed},
			{cReset, nil}, {cOpen, nil},
		}},
		{name: "server closes first", steps: []connStep{
			{cConfigure, nil}, {cOpen, nil}, {cServer, nil}, {cServerClose, eof}, {cRead, eof}, {cWrite, nil},
			{cClose, nil}, {cRead, eof}, {cWrite, closed}, {cReset, nil}, {cOpen, nil},
		}},
		{name: "close mid handshake", steps: []connStep{
			{cConfigure, nil}, {cOpen, nil}, {cClose, nil}, {cRead, eof}, {cHandshake, eof}, {cWrite, closed},
			{cClose, bad}, {cReset, nil}, {cOpen, nil},
		}},
		{name: "failed", steps: []connStep{
			{cConfigure, nil}, {cOpen, nil}, {cServerBad, unexpected}, {cRead, unexpected}, {cWrite, unexpected},
			{cHandshake, unexpected}, {cClose, bad}, {cReset, nil}, {cOpen, nil},
		}},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Conn
			var hc HandlerClient
			cfg := testConfig(nil)
			if err := hc.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			}
			sbuf := make([]byte, hc.MinSendBuffer())
			in, out := new(testStream), new(bytes.Buffer)
			var server *testServer
			buf := make([]byte, 64)
			for i, step := range test.steps {
				var err error
				switch step.op {
				case cConfigure:
					err = c.Configure(&hc, sbuf, nil)
				case cConfigureShort:
					err = c.Configure(&hc, sbuf[:len(sbuf)-1], nil)
				case cConfigureBare:
					err = c.Configure(new(HandlerClient), sbuf, nil)
				case cOpen, cOpenSmall, cOpenRecycled, cOpenUntracked:
					size := hc.MinRecvBuffer()
					if step.op == cOpenSmall {
						size--
					}
					in, out = new(testStream), new(bytes.Buffer)
					tr := newTestTransport(size, 0, in, out)
					var opened Transport = tr
					switch step.op {
					case cOpenRecycled:
						tr.recycle()
					case cOpenUntracked:
						opened = untrackedTransport{tr}
					}
					err = c.Open(opened)
				case cServer:
					if server, err = connServer(&scfg, out.Bytes(), in); err == nil {
						out.Reset()
						if err = c.Handshake(); err == nil {
							err = server.read(out.Bytes())
						}
					}
				case cServerBad:
					in.buf = append(in.buf, 99, 3, 3, 0, 1, 0)
					err = c.Handshake()
				case cServerClose:
					s := serverStream{buf: make([]byte, 64)}
					s.reset()
					s.record(&server.rk.out, tlsraw.ContentTypeAlert, []byte{1, 0}, 0)
					in.buf = append(in.buf, s.bytes()...)
					_, err = c.Read(buf)
				case cHandshake:
					err = c.Handshake()
				case cRead:
					_, err = c.Read(buf)
				case cWrite:
					_, err = c.Write([]byte("x"))
				case cClose:
					err = c.Close()
				case cReset:
					c.Reset()
				}
				if err != step.wantErr {
					t.Fatalf("step %d %v: want error %v, got %v", i, step.op, step.wantErr, err)
				}
			}
		})
	}
}

// TestConn exchanges application data both ways and closes each way over records that wrap the
// transport's ring, arrive in chunks and leave nothing readable behind once read.
func TestConn(t *testing.T) {
	tests := []struct {
		name      string
		extra     int  // Ring bytes past MinRecvBuffer.
		skewEnd   int  // Bytes before the ring's end where the server's first record lands; 0 at its start.
		chunk     int  // Most bytes a WaitInput read adds; 0 for no limit.
		sendBuf   int  // SendBuf length; 0 for MinSendBuffer.
		up, down  int  // Plaintext the client writes and the server sends it.
		zeroCopy  bool // The client reads with WaitInput, BufferedData and ReadDiscard.
		keyUpdate bool // The server requests a KeyUpdate before its data.
		empty     bool // The server sends an empty application data record before its data.
	}{
		{name: "one record", up: 100, down: 100},
		{name: "byte at a time", chunk: 1, up: 10, down: 300},
		{name: "records wrap ring", skewEnd: 1000, chunk: 700, up: 100, down: 40000},
		{name: "header straddles ring end", skewEnd: 2, up: 10, down: 100},
		{name: "header straddles, records wrap", skewEnd: 3, down: 3 * tlsraw.MaxPlaintext},
		{name: "roomy ring", extra: 1 << 14, skewEnd: 5000, chunk: 3000, down: 50000},
		{name: "records past SendBuf", up: 5000, down: 10},
		{name: "past MaxPlaintext", sendBuf: 1 << 15, up: tlsraw.MaxPlaintext + 1, down: tlsraw.MaxPlaintext + 1},
		{name: "zero-copy", zeroCopy: true, skewEnd: 1000, chunk: 999, up: 10, down: 40000},
		{name: "KeyUpdate requested", keyUpdate: true, up: 100, down: 100},
		{name: "empty record", empty: true, up: 1, down: 1},
		{name: "empty record zero-copy", empty: true, zeroCopy: true, up: 1, down: 1},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := newConnPeer(&scfg, test.sendBuf, test.extra, test.skewEnd)
			if err != nil {
				t.Fatal(err)
			}
			c := &p.c
			p.tr.chunk = test.chunk
			if test.keyUpdate {
				p.send(tlsraw.ContentTypeHandshake, rawMsg(tlsraw.HandshakeTypeKeyUpdate, 1))
				if err = p.server.common.asError(p.server.common.appUpdateOwn(&p.server.rk)); err != nil {
					t.Fatal(err)
				}
			}
			if test.empty {
				p.send(tlsraw.ContentTypeApplicationData, nil)
			}
			down := testPattern(test.down)
			p.send(tlsraw.ContentTypeApplicationData, slices.Collect(slices.Chunk(down, tlsraw.MaxPlaintext))...)

			var got []byte
			buf := make([]byte, 777)
			for len(got) < len(down) && err == nil {
				if !test.zeroCopy {
					var n int
					n, err = c.Read(buf)
					got = append(got, buf[:n]...)
					continue
				} else if err = c.WaitInput(c.SizeInput() + 1); err != lneto.ErrBufferFull {
					t.Fatalf("WaitInput past SizeInput: %v", err)
				} else if err = c.WaitInput(1); err != nil {
					break
				}
				var data, data1 []byte
				if data, data1, err = c.BufferedData(); len(data) == 0 || data1 != nil {
					t.Fatalf("BufferedData after WaitInput: %d %d bytes, %v", len(data), len(data1), err)
				}
				got = append(got, data...)
				var n int
				if n, err = c.ReadDiscard(len(data)); n != len(data) {
					t.Fatalf("ReadDiscard %d of %d bytes: %v", n, len(data), err)
				}
			}
			if err != nil {
				t.Fatalf("read %d of %d bytes: %v (%v)", len(got), len(down), err, connReason(c))
			} else if !bytes.Equal(got, down) {
				t.Fatal("client read other data than the server sent")
			}

			up := testPattern(test.up)
			if n, err := c.Write(up); n != len(up) || err != nil {
				t.Fatalf("Write %d of %d bytes: %v", n, len(up), err)
			}
			if test.keyUpdate {
				_, _, n, err := tlsraw.NextRecord(p.out.Bytes())
				if err != nil {
					t.Fatal(err)
				} else if err = p.server.readKeyUpdate(p.out.Next(n)); err != nil {
					t.Fatalf("server read KeyUpdate: %v", err)
				}
			}
			if got, err = p.receive(); err != nil {
				t.Fatal(err)
			} else if !bytes.Equal(got, up) {
				t.Fatalf("server read %d bytes, want %d", len(got), len(up))
			}

			if err = c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			} else if desc, err := p.server.readAlert(p.out.Bytes()); err != nil || desc != tlsraw.AlertCloseNotify {
				t.Fatalf("server read %v for close_notify: %v", desc, err)
			} else if !p.tr.closed {
				t.Fatal("Close left the transport open")
			}
			p.send(tlsraw.ContentTypeAlert, []byte{1, 0})
			if n, err := c.Read(buf); n != 0 || err != io.EOF {
				t.Fatalf("Read of the server's close_notify: %d %v", n, err)
			} else if !internal.IsZeroed(p.tr.ring.Buf...) {
				t.Fatal("records left readable in the transport")
			}
		})
	}
}

// TestConnTransport breaks the transport under a connected Conn: a stream ending or stalling
// before or inside a record, a failed write, a reset reusing its buffer under a view Conn holds.
// Reads retry what the transport did not settle; a recycled buffer is neither read nor written.
func TestConnTransport(t *testing.T) {
	const (
		tPong          = iota + 1 // The server seals "pong", not yet sent.
		tHalf                     // Half of what the server sealed is sent.
		tRest                     // The rest of it is sent.
		tEnd                      // The stream ends after what was sent.
		tRead                     // Read, of "pong" when it succeeds.
		tRead1                    // Read of one byte, "p" when it succeeds.
		tWait4                    // WaitInput(4).
		tWait5                    // WaitInput(5).
		tView                     // BufferedData, "pong" when it succeeds.
		tDiscard                  // ReadDiscard(1).
		tWrite                    // Write of one byte.
		tBreakWrite               // Transport writes fail.
		tFixWrite                 // Transport writes succeed.
		tRecycle                  // Transport reset, its buffer reused by another connection.
		tRecycleOnView            // Recycle once the transport hands out its next view.
		tReset                    // Conn.Reset.
		tClose                    // Conn.Close.
	)
	type step struct {
		op      int
		wantErr error
	}
	deadline, unexpectedEOF, closed := os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, net.ErrClosed
	tests := []struct {
		name  string
		steps []step
	}{
		{name: "EOF inside record", steps: []step{{tPong, nil}, {tHalf, nil}, {tEnd, nil}, {tRead, unexpectedEOF}, {tRead, unexpectedEOF}}},
		{name: "EOF at record boundary", steps: []step{{tPong, nil}, {tRest, nil}, {tEnd, nil}, {tRead, nil}, {tRead, unexpectedEOF}}},
		{name: "deadline inside record", steps: []step{{tPong, nil}, {tHalf, nil}, {tRead, deadline}, {tRest, nil}, {tRead, nil}}},
		{name: "deadline before record", steps: []step{{tRead, deadline}, {tPong, nil}, {tRest, nil}, {tRead, nil}}},
		{name: "write fails for good", steps: []step{
			{tBreakWrite, nil}, {tWrite, errTestWrite}, {tFixWrite, nil}, {tWrite, errTestWrite}, {tPong, nil}, {tRest, nil}, {tRead, nil},
		}},
		{name: "WaitInput past record", steps: []step{{tPong, nil}, {tRest, nil}, {tWait5, lneto.ErrShortBuffer}, {tWait4, nil}, {tRead, nil}}},
		{name: "recycled under Read", steps: []step{{tPong, nil}, {tRest, nil}, {tRead1, nil}, {tRecycle, nil}, {tRead, closed}, {tRead, closed}}},
		{name: "recycled under WaitInput", steps: []step{{tPong, nil}, {tRest, nil}, {tRead1, nil}, {tRecycle, nil}, {tWait4, closed}}},
		{name: "recycled under view", steps: []step{{tPong, nil}, {tRest, nil}, {tWait4, nil}, {tView, nil}, {tRecycle, nil}, {tDiscard, closed}}},
		{name: "recycled before view", steps: []step{{tPong, nil}, {tRest, nil}, {tWait4, nil}, {tView, nil}, {tRecycle, nil}, {tView, closed}}},
		{name: "recycled under Recv", steps: []step{{tPong, nil}, {tRest, nil}, {tRecycleOnView, nil}, {tRead, closed}}},
		{name: "recycled before Reset", steps: []step{{tPong, nil}, {tRest, nil}, {tRead1, nil}, {tRecycle, nil}, {tReset, nil}}},
		{name: "recycled before Write", steps: []step{{tRecycle, nil}, {tWrite, closed}, {tWrite, closed}}},
		{name: "recycled before Close", steps: []step{{tRecycle, nil}, {tClose, closed}}},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := newConnPeer(&scfg, 0, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			var sealed []byte
			buf := make([]byte, 64)
			for i, step := range test.steps {
				var err error
				switch step.op {
				case tPong:
					p.send(tlsraw.ContentTypeApplicationData, []byte("pong"))
					sealed, p.in.buf = p.in.buf, nil
				case tHalf:
					p.in.buf, sealed = append(p.in.buf, sealed[:len(sealed)/2]...), sealed[len(sealed)/2:]
				case tRest:
					p.in.buf, sealed = append(p.in.buf, sealed...), nil
				case tEnd:
					p.in.ended = true
				case tRead:
					var n int
					if n, err = p.c.Read(buf); err == nil && string(buf[:n]) != "pong" {
						t.Fatalf("step %d: read %q", i, buf[:n])
					}
				case tRead1:
					var n int
					if n, err = p.c.Read(buf[:1]); err == nil && string(buf[:n]) != "p" {
						t.Fatalf("step %d: read %q", i, buf[:n])
					}
				case tWait4:
					err = p.c.WaitInput(4)
				case tWait5:
					err = p.c.WaitInput(5)
				case tView:
					var data []byte
					if data, _, err = p.c.BufferedData(); err == nil && string(data) != "pong" {
						t.Fatalf("step %d: view %q", i, data)
					}
				case tDiscard:
					_, err = p.c.ReadDiscard(1)
				case tWrite:
					_, err = p.c.Write([]byte("x"))
				case tBreakWrite:
					p.tr.w = failWriter{}
				case tFixWrite:
					p.tr.w = &p.out
				case tRecycle:
					p.tr.mu.Lock()
					p.tr.recycle()
					p.tr.mu.Unlock()
					p.out.Reset() // What reaches out from here on goes to the connection that reused the transport.
				case tRecycleOnView:
					p.tr.recycleOnView = true
				case tReset:
					p.c.Reset()
				case tClose:
					err = p.c.Close()
				}
				if err != step.wantErr {
					t.Fatalf("step %d op %d: want error %v, got %v", i, step.op, step.wantErr, err)
				} else if bytes.IndexByte(buf, foreign) >= 0 {
					t.Fatalf("step %d op %d: read bytes of the connection that reused the transport", i, step.op)
				} else if p.tr.isReset() && bytes.Count(p.tr.ring.Buf, []byte{foreign}) != len(p.tr.ring.Buf) {
					t.Fatalf("step %d op %d: wrote to the buffer of the connection that reused the transport", i, step.op)
				} else if p.tr.isReset() && (p.out.Len() > 0 || p.tr.closed) {
					t.Fatalf("step %d op %d: wrote to or closed the connection that reused the transport", i, step.op)
				}
			}
		})
	}
}

// blockingStream is a stream whose Read blocks until fed, signalling waiting on each call.
type blockingStream struct {
	waiting chan struct{}
	feed    chan []byte
}

func (s *blockingStream) Read(b []byte) (int, error) {
	s.waiting <- struct{}{}
	return copy(b, <-s.feed), nil
}

// TestConnResetUnderRead resets Conn, then maybe opens it again, while a Read waits on the first
// transport: the stale Read fails without feeding that transport's records to a new session.
func TestConnResetUnderRead(t *testing.T) {
	tests := []struct {
		name string
		// reopen returns the transport Conn opens after Reset, nil for none. tr1 is the one Read waits on.
		reopen func(tr1 *testTransport, out *bytes.Buffer) *testTransport
	}{
		{name: "reset only"},
		{name: "reopen over another transport", reopen: func(tr1 *testTransport, out *bytes.Buffer) *testTransport {
			return newTestTransport(tr1.ring.Size(), 0, new(testStream), out)
		}},
		{name: "reopen over the reused connection", reopen: func(tr1 *testTransport, out *bytes.Buffer) *testTransport {
			tr2 := newTestTransport(tr1.ring.Size(), 0, new(testStream), out)
			tr2.gen, tr2.initial = tr1.gen, tr1.gen.Add(1) // Another handle on tr1's connection, reset for reuse.
			return tr2
		}},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := newConnPeer(&scfg, 0, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			p.send(tlsraw.ContentTypeApplicationData, []byte("pong"))
			sealed := p.in.buf
			p.in.buf = nil
			src := &blockingStream{waiting: make(chan struct{}), feed: make(chan []byte)}
			p.tr.src = src
			done := make(chan error, 1)
			go func() {
				_, err := p.c.Read(make([]byte, 64))
				done <- err
			}()
			<-src.waiting // Read blocks in the first transport's WaitInput.
			p.c.Reset()
			var out2 bytes.Buffer
			if test.reopen != nil {
				if err = p.c.Open(test.reopen(p.tr, &out2)); err != nil {
					t.Fatal(err)
				}
			}
			hello := slices.Clone(out2.Bytes())
			src.feed <- sealed
			if err = <-done; err != lneto.ErrBadState {
				t.Fatalf("stale Read: want %v, got %v", lneto.ErrBadState, err)
			} else if _, side, err := p.c.ErrReason(); side != SideOK || err != nil {
				t.Fatalf("stale Read failed the new session: %v %v", side, err)
			} else if test.reopen == nil {
				return
			} else if err = p.c.Handshake(); err != os.ErrDeadlineExceeded {
				t.Fatalf("new session Handshake: want it waiting on its transport, got %v", err)
			} else if !bytes.Equal(out2.Bytes(), hello) {
				t.Fatal("stale Read wrote to the new session's transport")
			}
		})
	}
}

// TestConnStalledHandshake has the server stall mid handshake with no deadline set: Close and Reset
// return without waiting on it, and the stalled Handshake ends once input arrives.
func TestConnStalledHandshake(t *testing.T) {
	tests := []struct {
		name          string
		op            func(c *Conn) error
		wantHandshake error
	}{
		{name: "Close", op: (*Conn).Close, wantHandshake: io.EOF},
		{name: "Reset", op: func(c *Conn) error { c.Reset(); return nil }, wantHandshake: lneto.ErrBadState},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Conn
			var hc HandlerClient
			cfg := testConfig(nil)
			if err := hc.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			} else if err = c.Configure(&hc, make([]byte, hc.MinSendBuffer()), nil); err != nil {
				t.Fatal(err)
			}
			src := &blockingStream{waiting: make(chan struct{}), feed: make(chan []byte)}
			if err := c.Open(newTestTransport(hc.MinRecvBuffer(), 0, src, new(bytes.Buffer))); err != nil {
				t.Fatal(err)
			}
			handshook := make(chan error, 1)
			go func() { handshook <- c.Handshake() }()
			<-src.waiting // Handshake waits on a server that never answers.
			done := make(chan error, 1)
			go func() { done <- test.op(&c) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s waits on the stalled Handshake", test.name)
			}
			src.feed <- []byte{byte(tlsraw.ContentTypeHandshake), 3, 3, 0, 1} // A header ends the wait.
			if err := <-handshook; err != test.wantHandshake {
				t.Fatalf("stalled Handshake: want %v, got %v", test.wantHandshake, err)
			}
		})
	}
}

// waitingConn is a net.Conn whose Read signals waiting before blocking on a silent peer.
type waitingConn struct {
	net.Conn
	waiting chan struct{} // Capacity 1: signals the first Read on.
}

func (c waitingConn) Read(b []byte) (int, error) {
	select {
	case c.waiting <- struct{}{}:
	default:
	}
	return c.Conn.Read(b)
}

// TestConnResetStalledHandshake resets Conn under a Handshake stalled on a silent server with no
// deadline set, then opens it over another transport: neither Handshake waits on the silent server.
func TestConnResetStalledHandshake(t *testing.T) {
	var c Conn
	var hc HandlerClient
	cfg := testConfig(nil)
	if err := hc.Configure(&cfg, testResources()); err != nil {
		t.Fatal(err)
	} else if err = c.Configure(&hc, make([]byte, hc.MinSendBuffer()), nil); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	src := waitingConn{Conn: client, waiting: make(chan struct{}, 1)}
	if err := c.Open(newTestTransport(hc.MinRecvBuffer(), 0, src, io.Discard)); err != nil {
		t.Fatal(err)
	}
	stalled := make(chan error, 1)
	go func() { stalled <- c.Handshake() }()
	<-src.waiting
	c.Reset()
	if err := c.Open(newTestTransport(hc.MinRecvBuffer(), 0, new(testStream), io.Discard)); err != nil {
		t.Fatal(err)
	}
	reopened := make(chan error, 1)
	go func() { reopened <- c.Handshake() }()
	timeout := time.After(2 * time.Second)
	for _, hs := range []struct {
		name string
		got  chan error
		want error
	}{
		{name: "reopened", got: reopened, want: os.ErrDeadlineExceeded}, // testStream holds nothing.
		{name: "stalled", got: stalled, want: lneto.ErrBadState},
	} {
		select {
		case err := <-hs.got:
			if err != hs.want {
				t.Fatalf("%s Handshake: want %v, got %v", hs.name, hs.want, err)
			}
		case <-timeout:
			t.Fatalf("%s Handshake waits on the silent server", hs.name)
		}
	}
}

// TestConnViewMidHandshake has BufferedData called as another goroutine would each time input
// arrives while Handshake waits on it: it handles none of the handshake's records, whose loss
// would leave Handshake waiting on bytes the server never sends.
func TestConnViewMidHandshake(t *testing.T) {
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, chunk := range []int{0, 1, 100} {
		t.Run(fmt.Sprintf("chunk=%d", chunk), func(t *testing.T) {
			var c Conn
			var hc HandlerClient
			cfg := testConfig(nil)
			if err := hc.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			} else if err = c.Configure(&hc, make([]byte, hc.MinSendBuffer()), nil); err != nil {
				t.Fatal(err)
			}
			var in testStream
			var out bytes.Buffer
			tr := newTestTransport(hc.MinRecvBuffer(), 0, &in, &out)
			tr.chunk = chunk
			if err := c.Open(tr); err != nil {
				t.Fatal(err)
			}
			server, err := connServer(&scfg, out.Bytes(), &in)
			if err != nil {
				t.Fatal(err)
			}
			out.Reset()
			tr.onInput = func() {
				if data, data1, err := c.BufferedData(); len(data) != 0 || data1 != nil || err != nil {
					t.Errorf("BufferedData mid handshake: %d, %d bytes, %v", len(data), len(data1), err)
				}
			}
			if err = c.Handshake(); err != nil {
				t.Fatalf("Handshake: %v", err)
			} else if err = server.read(out.Bytes()); err != nil {
				t.Fatalf("server read flight: %v", err)
			}
		})
	}
}

// TestConnHeaderStraddle has a header claiming a record past MaxCiphertext straddle the ring's
// end: Conn joins it so the client refuses it with record_overflow, never waiting for its body.
func TestConnHeaderStraddle(t *testing.T) {
	for _, skewEnd := range []int{1, 2, 4, 5} {
		t.Run(fmt.Sprintf("skewEnd=%d", skewEnd), func(t *testing.T) {
			var c Conn
			var hc HandlerClient
			cfg := testConfig(nil)
			if err := hc.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			} else if err = c.Configure(&hc, make([]byte, hc.MinSendBuffer()), nil); err != nil {
				t.Fatal(err)
			}
			in := testStream{buf: []byte{byte(tlsraw.ContentTypeHandshake), 3, 3, 0xff, 0xff}}
			var out bytes.Buffer
			tr := newTestTransport(hc.MinRecvBuffer(), skewEnd, &in, &out)
			if err := c.Open(tr); err != nil {
				t.Fatal(err)
			}
			_, _, hello, _ := tlsraw.NextRecord(out.Bytes())
			out.Next(hello)
			wantAlert := []byte{byte(tlsraw.ContentTypeAlert), 3, 3, 0, 2, byte(tlsraw.AlertLevelFatal), byte(tlsraw.AlertRecordOverflow)}
			if err := c.Handshake(); err != tlsraw.AlertRecordOverflow {
				t.Fatalf("Handshake: want record_overflow, got %v", err)
			} else if _, side, _ := c.ErrReason(); side != SideSent {
				t.Fatalf("ErrReason side %v, want %v", side, SideSent)
			} else if !bytes.Equal(out.Bytes(), wantAlert) {
				t.Fatalf("client wrote % x, want alert % x", out.Bytes(), wantAlert)
			}
		})
	}
}

// TestConnAllocs checks Write and Read of application data allocate nothing once connected.
func TestConnAllocs(t *testing.T) {
	const runs = 50
	scfg := testServerConfig(newTestCred(t, 's'))
	p, err := newConnPeer(&scfg, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pongs := make([][]byte, runs+1) // AllocsPerRun warms up with one more run.
	for i := range pongs {
		pongs[i] = []byte("pong")
	}
	p.send(tlsraw.ContentTypeApplicationData, pongs...)
	p.tr.w = io.Discard
	ping, buf := []byte("ping"), make([]byte, 64)
	allocs := testing.AllocsPerRun(runs, func() {
		if _, err := p.c.Write(ping); err != nil {
			panic(err)
		} else if n, err := p.c.Read(buf); err != nil || string(buf[:n]) != "pong" {
			panic(fmt.Sprint(buf[:n], err))
		}
	})
	if allocs != 0 {
		t.Errorf("Write and Read allocs=%v, want 0", allocs)
	}
}

func connReason(c *Conn) string {
	alert, side, err := c.ErrReason()
	return fmt.Sprintf("ErrReason %v %v %v", alert, side, err)
}
