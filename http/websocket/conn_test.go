package websocket

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/tcp"
)

var (
	_ Transport = (*tcp.Conn)(nil) // compile-time check of interface implementation.
	_ Transport = tcp.ConnHandle{}
	_ Transport = net.Conn(nil)
)

const testTimeout = 10 * time.Second // Of what is not to block.

// testTransport receives in, at most chunk bytes at once if set, and then fails with inErr, io.EOF if nil.
type testTransport struct {
	in     []byte
	chunk  int
	inErr  error
	out    []byte
	outErr error // Fails writes halfway.
	closed bool
	calls  int // To Read.
}

func (tr *testTransport) Read(b []byte) (int, error) {
	tr.calls++
	if len(tr.in) == 0 {
		if tr.inErr == io.ErrNoProgress {
			return 0, nil
		} else if tr.inErr != nil {
			return 0, tr.inErr
		}
		return 0, io.EOF
	}
	if tr.chunk > 0 {
		b = b[:min(len(b), tr.chunk)]
	}
	n := copy(b, tr.in)
	tr.in = tr.in[n:]
	return n, nil
}

func (tr *testTransport) Write(b []byte) (int, error) {
	if tr.closed {
		return 0, errTest("write to closed transport")
	} else if tr.outErr != nil {
		b = b[:len(b)/2]
	}
	tr.out = append(tr.out, b...)
	return len(b), tr.outErr
}

func (tr *testTransport) Close() error                     { tr.closed = true; return nil }
func (tr *testTransport) SetDeadline(time.Time) error      { return nil }
func (tr *testTransport) SetReadDeadline(time.Time) error  { return nil }
func (tr *testTransport) SetWriteDeadline(time.Time) error { return nil }

func sampleEntropy(dst []byte) (int, error) { return copy(dst, testNonce), nil }

// newTestConn returns a Conn configured with buffers of size bytes.
func newTestConn(t testing.TB, size int) *Conn {
	c := new(Conn)
	if err := c.Configure(make([]byte, size), make([]byte, size), Config{Entropy: sampleEntropy}); err != nil {
		t.Fatal(err)
	}
	return c
}

// newTestRequest returns a request to make of a test server.
func newTestRequest(size int) *httpraw.HeaderV1 {
	hdr := new(httpraw.HeaderV1)
	hdr.Reset(make([]byte, 0, size), 16)
	hdr.SetRequestTarget("/chat")
	hdr.Set("Host", "server.example.com")
	return hdr
}

// testPipe returns a client and server connected to each other without any buffering between them.
func testPipe(t testing.TB, size int) (cl, sv *Conn) {
	clPipe, svPipe := net.Pipe()
	return testConnect(t, size, clPipe, svPipe)
}

// testTCP returns a client and server connected to each other.
func testTCP(t testing.TB, size int) (cl, sv *Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	clTCP, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	svTCP, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return testConnect(t, size, clTCP, svTCP)
}

func testConnect(t testing.TB, size int, clNet, svNet net.Conn) (cl, sv *Conn) {
	t.Cleanup(func() { clNet.Close(); svNet.Close() })
	clNet.SetDeadline(time.Now().Add(testTimeout))
	svNet.SetDeadline(time.Now().Add(testTimeout))
	go func() {
		svNet.Read(make([]byte, 1024))
		svNet.Write([]byte(testResponse))
	}()
	cl, sv = newTestConn(t, size), newTestConn(t, size)
	if err := cl.OpenClient(clNet, newTestRequest(512), sha1.New()); err != nil {
		t.Fatal(err)
	} else if err = sv.OpenServer(svNet); err != nil {
		t.Fatal(err)
	}
	return cl, sv
}

// readAll returns all messages received, as "text:hello", until an error.
func readAll(c *Conn, size int) (msgs []string, err error) {
	if size == 0 {
		buf := make([]byte, 1<<20)
		for {
			n, op, err := c.ReadMessage(buf)
			if err == io.ErrUnexpectedEOF {
				_, err = c.NextMessage() // Is to tell whether a Close frame cut the message.
			}
			if err != nil {
				return msgs, err
			}
			msgs = append(msgs, op.String()+":"+string(buf[:n]))
		}
	}
	buf := make([]byte, size)
	for {
		op, err := c.NextMessage()
		if err != nil {
			return msgs, err
		}
		var msg strings.Builder
		msg.WriteString(op.String())
		msg.WriteString(":")
		for err == nil {
			var n int
			n, err = c.Read(buf)
			msg.Write(buf[:n])
		}
		if err != io.EOF {
			continue // NextMessage is to tell what ended c.
		} else if _, err = c.Read(buf); err != io.EOF {
			return msgs, errTest("read past message")
		}
		msgs = append(msgs, msg.String())
	}
}

func TestConnRead(t *testing.T) {
	big := strings.Repeat("0123456789", 700)
	errTransport := errors.New("transport failed")
	for _, test := range []struct {
		name     string
		frames   []testFrame
		inErr    error
		wantMsgs []string
		wantSent []string
		wantErr  error
	}{
		{name: "nothing", wantErr: io.ErrUnexpectedEOF},
		{name: "transport error", frames: []testFrame{text("a")}, inErr: errTransport, wantMsgs: []string{"text:a"}, wantErr: errTransport},
		{name: "no progress", inErr: io.ErrNoProgress, wantErr: io.ErrNoProgress},
		{name: "part of header", frames: []testFrame{raw("\x81")}, wantErr: io.ErrUnexpectedEOF},
		{name: "part of message", frames: []testFrame{part(FrameText, "a")}, wantErr: io.ErrUnexpectedEOF},
		{name: "part of large frame", frames: []testFrame{raw(string(frame(FrameText, big).append(nil, RoleClient)[:6000]))}, inErr: errTransport, wantErr: errTransport},
		{name: "messages", frames: []testFrame{text("a"), text(""), frame(FrameBinary, big), part(FrameText, "b"), ping("x"), part(FrameContinuation, ""), frame(FrameContinuation, "c"), closing(StatusGoingAway, "bye")},
			wantMsgs: []string{"text:a", "text:", "binary:" + big, "text:bc"}, wantSent: []string{"pong:x", "connection close:1001:"}, wantErr: io.EOF},
		{name: "close in message", frames: []testFrame{part(FrameText, "a"), closing(StatusGoingAway, "")},
			wantSent: []string{"connection close:1001:"}, wantErr: io.EOF},
		{name: "protocol error", frames: []testFrame{text("a"), frame(3, ""), text("b")},
			wantMsgs: []string{"text:a"}, wantSent: []string{"connection close:1002:"}, wantErr: StatusProtocolError},
	} {
		for _, size := range []int{MinBufferSize, 4096} {
			for _, chunk := range []int{0, 1, 100} {
				for _, readSize := range []int{0, 3, 5000} {
					tr := testTransport{inErr: test.inErr, chunk: chunk}
					for _, f := range test.frames {
						tr.in = f.append(tr.in, RoleClient)
					}
					c := newTestConn(t, size)
					if err := c.OpenServer(&tr); err != nil {
						t.Fatal(err)
					}
					msgs, err := readAll(c, readSize)
					sent, derr := describe(tr.out, RoleServer)
					name := fmt.Sprintf("%s: size=%d chunk=%d read=%d", test.name, size, chunk, readSize)
					if err != test.wantErr || derr != nil {
						t.Errorf("%s: want error %v, got %v, %v", name, test.wantErr, err, derr)
					} else if !slices.Equal(msgs, test.wantMsgs) || !slices.Equal(sent, test.wantSent) {
						t.Errorf("%s: want %.99q and %q sent, got %.99q and %q", name, test.wantMsgs, test.wantSent, msgs, sent)
					}
				}
			}
		}
	}
}

// TestConnReadSizes has a frame larger than rxBuf be read in parts of different sizes and checks the calls that take to the
// Transport: none is wasted on a read smaller than rxBuf, nor rxBuf on a larger one.
func TestConnReadSizes(t *testing.T) {
	const rxSize = 256
	big := make([]byte, 4096)
	for i := range big {
		big[i] = byte(i ^ i>>8)
	}
	wire := frame(FrameBinary, string(big)).append(nil, RoleClient)
	wire = ping("x").append(wire, RoleClient)
	wire = text("next").append(wire, RoleClient)
	for _, test := range []struct {
		readSize int // ReadMessage if 0.
		maxCalls int // To read the Transport.
	}{
		{readSize: 1, maxCalls: 17}, // As many as rxBuf fits in wire.
		{readSize: rxSize - 1, maxCalls: 17},
		{readSize: rxSize, maxCalls: 17},
		{readSize: 4 * rxSize, maxCalls: 6},
		{readSize: 2 * len(big), maxCalls: 3}, // Start of the frame, the rest and what follows.
		{readSize: 0, maxCalls: 3},
	} {
		tr := testTransport{in: wire}
		c := newTestConn(t, rxSize)
		if err := c.OpenServer(&tr); err != nil {
			t.Fatal(err)
		}
		// read reads into memory larger than the message or of readSize, checking that only p[:n] is written.
		read := func() (msg []byte, err error) {
			const unset = 0xa5
			p := make([]byte, cmp.Or(test.readSize, 2*len(big)))
			if test.readSize != 0 {
				_, err = c.NextMessage()
			}
			for err == nil {
				for i := range p {
					p[i] = unset
				}
				var n int
				if test.readSize == 0 {
					n, _, err = c.ReadMessage(p)
					err = cmp.Or(err, io.EOF)
				} else {
					n, err = c.Read(p)
				}
				msg = append(msg, p[:n]...)
				for _, b := range p[n:] {
					if b != unset {
						return msg, errTest("wrote past data read")
					}
				}
			}
			if err == io.EOF {
				err = nil
			}
			return msg, err
		}
		for _, want := range []string{string(big), "next"} {
			if got, err := read(); err != nil || string(got) != want {
				t.Errorf("read %d: want %d byte message, got %d, %v", test.readSize, len(want), len(got), err)
			}
		}
		if tr.calls > test.maxCalls {
			t.Errorf("read %d: want %d calls to Transport at most, got %d", test.readSize, test.maxCalls, tr.calls)
		}
		if sent, err := describe(tr.out, RoleServer); err != nil || !slices.Equal(sent, []string{"pong:x"}) {
			t.Errorf("read %d: want ping answered, got %q, %v", test.readSize, sent, err)
		}
	}
}

// TestConnReadInterrupted has the Transport fail halfway a frame larger than rxBuf and then go on.
func TestConnReadInterrupted(t *testing.T) {
	big := strings.Repeat("0123456789", 300)
	wire := frame(FrameText, big).append(nil, RoleClient)
	wire = text("next").append(wire, RoleClient)
	for _, skip := range []bool{false, true} {
		tr := testTransport{in: wire[:1001], inErr: os.ErrDeadlineExceeded}
		c := newTestConn(t, MinBufferSize)
		if err := c.OpenServer(&tr); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2*len(big))
		n, op, err := c.ReadMessage(buf)
		if err != os.ErrDeadlineExceeded || op != FrameText || string(buf[:n]) != big[:1001-8] {
			t.Fatalf("want start of message and deadline error, got %d bytes, %v, %v", n, op, err)
		}
		tr.in = wire[1001:]
		if !skip {
			for err = nil; err == nil; {
				var m int
				m, err = c.Read(buf[n:])
				n += m
			}
			if err != io.EOF || string(buf[:n]) != big {
				t.Errorf("want message whole, got %d bytes, %v", n, err)
			}
		}
		if n, _, err = c.ReadMessage(buf); err != nil || string(buf[:n]) != "next" {
			t.Errorf("skip=%v: want next message, got %.9q, %v", skip, buf[:n], err)
		}
	}
}

// Read after NextMessage timed out skipping a message returns only data of that message.
// Returned the start of the ping received meanwhile, still masked.
func TestConnSkipInterrupted(t *testing.T) {
	tr := testTransport{in: part(FrameText, "hello").append(nil, RoleClient), inErr: os.ErrDeadlineExceeded}
	c := newTestConn(t, MinBufferSize)
	if err := c.OpenServer(&tr); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	n, op, err := c.ReadMessage(buf[:1])
	if string(buf[:n]) != "h" || op != FrameText || err != lneto.ErrShortBuffer {
		t.Fatalf("got %q, %v, %v", buf[:n], op, err)
	}
	wire := frame(FrameContinuation, " world").append(ping("0123456789").append(nil, RoleClient), RoleClient)
	tr.in = wire[:15] // Ping without its last byte.
	if _, err = c.NextMessage(); err != os.ErrDeadlineExceeded {
		t.Fatal("want deadline error, got", err)
	}
	tr.in = wire[15:]
	if n, err = c.Read(buf[:]); string(buf[:n]) != " world" || err != nil {
		t.Errorf("want rest of message, got %q, %v", buf[:n], err)
	}
}

// TestConnReadPartly has messages be read in part only.
func TestConnReadPartly(t *testing.T) {
	var tr testTransport
	for _, f := range []testFrame{
		part(FrameText, "hello"), ping(""), frame(FrameContinuation, " world"), part(FrameText, "skip"), frame(FrameContinuation, "ped"), part(FrameText, "a"), frame(FrameContinuation, "bc"), text("last"),
		part(FrameText, "cut"), closing(StatusNormalClosure, "bye"),
	} {
		tr.in = f.append(tr.in, RoleClient)
	}
	c := newTestConn(t, MinBufferSize)
	if err := c.OpenServer(&tr); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	if _, err := c.Read(buf[:]); err != lneto.ErrBadState {
		t.Error("want no message to read before NextMessage, got", err)
	}
	// Continue after short buffer.
	n, op, err := c.ReadMessage(buf[:])
	if string(buf[:n]) != "hello wo" || op != FrameText || err != lneto.ErrShortBuffer {
		t.Fatalf("got %q, %v, %v", buf[:n], op, err)
	}
	n, err = c.Read(buf[:])
	if string(buf[:n]) != "rld" || err != nil {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	// Skip a message in whole and then in part.
	for range 2 {
		if op, err = c.NextMessage(); err != nil || op != FrameText {
			t.Fatal(op, err)
		}
	}
	if n, err = c.Read(buf[:1]); string(buf[:n]) != "a" || err != nil {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	if n, _, err = c.ReadMessage(buf[:4]); string(buf[:n]) != "last" || err != nil {
		t.Fatalf("got %q, %v", buf[:n], err) // Fits exactly.
	}
	n, _, err = c.ReadMessage(buf[:])
	if string(buf[:n]) != "cut" || err != io.ErrUnexpectedEOF {
		t.Fatalf("got %q, %v", buf[:n], err)
	} else if _, err = c.NextMessage(); err != io.EOF {
		t.Error("want io.EOF after Close frame, got", err)
	} else if status, reason := c.CloseStatus([]byte("good")); status != StatusNormalClosure || string(reason) != "goodbye" {
		t.Error("unexpected close status", status, string(reason))
	}
}

func TestConnWrite(t *testing.T) {
	for _, size := range []int{MinBufferSize, 1000, 70000} {
		c := newTestConn(t, size)
		var tr testTransport
		if err := c.OpenServer(&tr); err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, n := range []int{0, 1, size - 1, size, 3 * size} {
			msg := strings.Repeat("a", n)
			err := c.WriteMessage(FrameText, []byte(msg))
			if err == nil {
				err = c.WriteFragment(FrameBinary, []byte(msg), false)
			}
			if err == nil {
				err = c.WriteFragment(FrameBinary, []byte("end"), true)
			}
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, "text:"+msg, "binary:"+msg+"end")
		}
		if err := c.CloseWrite(StatusGoingAway, "bye"); err != nil {
			t.Fatal(err)
		} else if err = c.WriteMessage(FrameText, nil); err != net.ErrClosed {
			t.Error("want net.ErrClosed writing after CloseWrite, got", err)
		}
		// A client reads what c sent.
		cl := newTestConn(t, max(size, 256)) // Fits its request.
		trcl := testTransport{in: append([]byte(testResponse), tr.out...)}
		if err := cl.OpenClient(&trcl, newTestRequest(512), sha1.New()); err != nil {
			t.Fatal(err)
		}
		got, err := readAll(cl, 0)
		status, reason := cl.CloseStatus(nil)
		if err != io.EOF || !slices.Equal(got, want) {
			t.Errorf("want %.99q, got %.99q, %v", want, got, err)
		} else if status != StatusGoingAway || string(reason) != "bye" {
			t.Errorf("unexpected close status %d %q", status, reason)
		}
	}
}

// Writing fails for good once a message was sent in part for lack of a masking key.
// The next message was sent as the rest of it, merging both.
func TestConnWriteNoEntropy(t *testing.T) {
	errEntropy := errors.New("no entropy")
	for _, pinged := range []bool{false, true} { // While writing: the ping goes between frames and is what lacks a key.
		c := newTestConn(t, 256) // Fits the request.
		tr := testTransport{in: []byte(testResponse)}
		if err := c.OpenClient(&tr, newTestRequest(512), sha1.New()); err != nil {
			t.Fatal(err)
		}
		tr.out = nil
		c.h.entropy = func(dst []byte) (int, error) {
			if len(tr.out) > 0 {
				return 0, errEntropy
			} else if pinged {
				c.h.PingStart()
			}
			return sampleEntropy(dst)
		}
		if err := c.WriteMessage(FrameText, make([]byte, 300)); err != errEntropy {
			t.Fatal("want entropy error, got", err)
		}
		c.h.entropy = sampleEntropy
		if err := c.WriteMessage(FrameText, []byte("next")); err != errEntropy {
			sent, _ := describe(tr.out, RoleClient)
			t.Errorf("pinged=%v: want entropy error, got %v after sending %q", pinged, err, sent)
		}
	}
}

func TestConnOpenClient(t *testing.T) {
	errTransport := errors.New("transport failed")
	hi := string(text("hi").append(nil, RoleServer))
	withField := func(field string) string {
		return strings.Replace(testResponse, "\r\n\r\n", "\r\n"+field+"\r\n\r\n", 1)
	}
	for _, test := range []struct {
		name         string
		response     string
		inErr        error
		outErr       error
		offer        string // Sec-WebSocket-Protocol.
		bufSize      int    // Defaults to enough.
		wantErr      error
		wantStatus   string // Response's, as read from the header.
		wantMessages []string
	}{
		{name: "open", response: testResponse, wantStatus: "101"},
		{name: "messages right after", response: testResponse + hi + hi, wantStatus: "101", wantMessages: []string{"text:hi", "text:hi"}},
		{name: "many messages right after", response: testResponse + strings.Repeat(hi, 500), wantStatus: "101", wantMessages: slices.Repeat([]string{"text:hi"}, 500)},
		{name: "subprotocol", offer: "a, b", response: withField("Sec-WebSocket-Protocol: b"), wantStatus: "101"},
		{name: "subprotocol not chosen", offer: "a, b", response: testResponse, wantStatus: "101"},
		{name: "subprotocol not offered", response: withField("Sec-WebSocket-Protocol: b"), wantErr: lneto.ErrUnsupported, wantStatus: "101"},
		{name: "refused", response: "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno", wantErr: lneto.ErrConnRefused, wantStatus: "403"},
		{name: "wrong proof", response: strings.Replace(testResponse, testAccept, testKey, 1), wantErr: lneto.ErrInvalidField, wantStatus: "101"},
		{name: "no response", wantErr: io.ErrUnexpectedEOF},
		{name: "half a response", response: testResponse[:40], wantErr: io.ErrUnexpectedEOF, wantStatus: "101"},
		{name: "read error", inErr: errTransport, wantErr: errTransport},
		{name: "write error", outErr: errTransport, wantErr: errTransport},
		{name: "response too large", response: withField("A: " + strings.Repeat("a", 1000)), wantErr: httpraw.ErrBufferExhausted, wantStatus: "101"},
		{name: "request too large", response: testResponse, bufSize: MinBufferSize, offer: strings.Repeat("a", 100), wantErr: lneto.ErrShortBuffer},
	} {
		for _, chunk := range []int{0, 1, 150} {
			c := newTestConn(t, cmp.Or(test.bufSize, 256))
			hdr := newTestRequest(512)
			if test.offer != "" {
				hdr.Set("Sec-WebSocket-Protocol", test.offer)
			}
			tr := testTransport{in: []byte(test.response), chunk: chunk, inErr: test.inErr, outErr: test.outErr}
			err := c.OpenClient(&tr, hdr, sha1.New())
			status, _ := hdr.Status()
			if err != test.wantErr || string(status) != test.wantStatus {
				t.Errorf("%s: chunk=%d: want error %v and status %s, got %v and %s", test.name, chunk, test.wantErr, test.wantStatus, err, status)
				continue
			}
			if err != nil {
				if err = c.OpenServer(&tr); err != nil {
					t.Errorf("%s: can not open again: %v", test.name, err)
				}
				continue
			}
			msgs, err := readAll(c, 0)
			if err != io.ErrUnexpectedEOF || !slices.Equal(msgs, test.wantMessages) {
				t.Errorf("%s: chunk=%d: want %d messages, got %d, %v", test.name, chunk, len(test.wantMessages), len(msgs), err)
			}
			var req httpraw.HeaderV1
			err = parseTestRequest(&req, tr.out)
			if err != nil || string(req.RequestTarget()) != "/chat" || string(req.Get("Sec-WebSocket-Protocol")) != test.offer {
				t.Errorf("%s: unexpected request %q: %v", test.name, tr.out, err)
			}
		}
	}

	// Only len(sendBuf) bytes are written to, whatever its capacity.
	// The request was written past them before returning the error.
	mem := make([]byte, 512)
	var small Conn
	small.Configure(make([]byte, MinBufferSize), mem[:MinBufferSize], Config{Entropy: sampleEntropy})
	err := small.OpenClient(new(testTransport), newTestRequest(512), sha1.New())
	if past := bytes.Trim(mem[MinBufferSize:], "\x00"); err != lneto.ErrShortBuffer || len(past) > 0 {
		t.Errorf("want short buffer, got %v having written %q past it", err, past)
	}

	// Randomness is not made do without.
	errEntropy := errors.New("no entropy")
	for _, wantErr := range []error{errEntropy, lneto.ErrMismatchLen} {
		var c Conn
		c.Configure(make([]byte, 256), make([]byte, 256), Config{Entropy: func(dst []byte) (int, error) {
			if wantErr == errEntropy {
				return len(dst), wantErr
			}
			return len(dst) - 1, nil
		}})
		tr := testTransport{in: []byte(testResponse)}
		if err := c.OpenClient(&tr, newTestRequest(512), sha1.New()); err != wantErr || len(tr.out) > 0 {
			t.Errorf("want %v and nothing sent, got %v, %q", wantErr, err, tr.out)
		}
	}
}

// TestConnLifecycle runs steps in order from the zero value, each with the error it returns.
func TestConnLifecycle(t *testing.T) {
	errTransport := errors.New("transport failed")
	var tr *testTransport // Last opened.
	type step struct {
		name    string
		do      func(c *Conn) error
		wantErr error
	}
	configure := func(rx, tx int, wantErr error) step {
		return step{"configure", func(c *Conn) error { return c.Configure(make([]byte, rx), make([]byte, tx), Config{}) }, wantErr}
	}
	open := func(wantErr error, frames ...testFrame) step {
		return step{"open", func(c *Conn) error {
			next := new(testTransport)
			for _, f := range frames {
				next.in = f.append(next.in, RoleClient)
			}
			err := c.OpenServer(next)
			if err == nil {
				tr = next
			}
			return err
		}, wantErr}
	}
	openClient := func(wantErr error) step {
		return step{"open client", func(c *Conn) error {
			return c.OpenClient(new(testTransport), newTestRequest(512), sha1.New())
		}, wantErr}
	}
	write := func(wantErr error) step {
		return step{"write", func(c *Conn) error { return c.WriteMessage(FrameText, []byte("hi")) }, wantErr}
	}
	status := func(wantErr error) step { return step{"err", (*Conn).Err, wantErr} }
	begin := step{"write fragment", func(c *Conn) error { return c.WriteFragment(FrameText, []byte("hi"), false) }, nil}
	next := func(wantErr error) step {
		return step{"next message", func(c *Conn) error { _, err := c.NextMessage(); return err }, wantErr}
	}
	read := func(wantErr error) step {
		return step{"read", func(c *Conn) error { _, err := c.Read(make([]byte, 1024)); return err }, wantErr}
	}
	sendPing := func(wantErr error) step {
		return step{"ping", func(c *Conn) error { _, err := c.Ping(); return err }, wantErr}
	}
	closeWrite := func(wantErr error) step {
		return step{"close write", func(c *Conn) error { return c.CloseWrite(StatusGoingAway, "") }, wantErr}
	}
	closeAll := func(wantErr error) step { return step{"close", (*Conn).Close, wantErr} }
	reset := step{"reset", func(c *Conn) error { c.Reset(); return nil }, nil}
	fail := func(err error) step {
		return step{"fail transport", func(c *Conn) error { tr.outErr = err; return nil }, nil}
	}
	// sent checks what was written to the last transport opened and whether it was closed.
	sent := func(closed bool, want ...string) step {
		return step{"sent", func(c *Conn) error {
			got, err := describe(tr.out, RoleServer)
			if err == nil && (!slices.Equal(got, want) || tr.closed != closed) {
				err = fmt.Errorf("want closed=%v after %q, got closed=%v after %q", closed, want, tr.closed, got)
			}
			return err
		}, nil}
	}
	deadline := func(wantErr error) step {
		return step{"deadline", func(c *Conn) error {
			now := time.Now()
			for _, err := range []error{c.SetDeadline(now), c.SetReadDeadline(now), c.SetWriteDeadline(now)} {
				if err != wantErr {
					return fmt.Errorf("want %v setting deadlines, got %v", wantErr, err)
				}
			}
			return nil
		}, nil}
	}
	const enough = MinBufferSize
	ready := []step{configure(enough, enough, nil)}

	for _, test := range []struct {
		name  string
		steps []step
	}{
		{name: "not open", steps: []step{
			read(lneto.ErrBadState), open(lneto.ErrInvalidConfig), configure(enough-1, enough, lneto.ErrShortBuffer), configure(enough, enough-1, lneto.ErrShortBuffer),
			write(lneto.ErrBadState), next(lneto.ErrBadState), read(lneto.ErrBadState), sendPing(lneto.ErrBadState), closeWrite(lneto.ErrBadState), closeAll(lneto.ErrBadState),
			status(lneto.ErrBadState), deadline(lneto.ErrBadState), reset, configure(enough, enough, nil), write(lneto.ErrBadState),
			openClient(lneto.ErrInvalidConfig), // No entropy.
		}},
		{name: "open", steps: append(ready,
			open(nil), status(nil), deadline(nil), open(lneto.ErrBadState), openClient(lneto.ErrBadState), configure(enough, enough, lneto.ErrBadState),
			write(nil), sendPing(nil), sent(false, "text:hi", "ping:\x00\x00\x00\x01"),
		)},
		{name: "close", steps: append(ready,
			open(nil), closeAll(nil), sent(true, "connection close:1000:"), write(net.ErrClosed), sendPing(net.ErrClosed), closeWrite(net.ErrClosed),
			status(net.ErrClosed), closeAll(nil), sent(true, "connection close:1000:"),
		)},
		{name: "close write", steps: append(ready,
			open(nil, ping("x"), text("a"), closing(StatusGoingAway, "")), closeWrite(nil), closeWrite(net.ErrClosed), write(net.ErrClosed),
			next(nil), next(io.EOF), closeAll(nil), sent(true, "connection close:1001:"),
		)},
		{name: "peer closes", steps: append(ready,
			open(nil, closing(StatusNormalClosure, "")), next(io.EOF), next(io.EOF), status(net.ErrClosed), write(net.ErrClosed), closeWrite(net.ErrClosed),
			sent(false, "connection close:1000:"), closeAll(nil), sent(true, "connection close:1000:"),
		)},
		{name: "write fails", steps: append(ready,
			open(nil, ping(""), text("a")), fail(errTransport), write(errTransport), fail(nil),
			status(errTransport), write(errTransport), sendPing(errTransport), closeWrite(errTransport), next(nil), closeAll(errTransport), write(net.ErrClosed),
			reset, open(nil), write(nil), sent(false, "text:hi"),
		)},
		{name: "reset in message", steps: append(ready, // Messages of different connections do not mix.
			open(nil, part(FrameText, "a"), part(FrameContinuation, "a")), next(nil), begin, reset, write(lneto.ErrBadState), next(lneto.ErrBadState), read(lneto.ErrBadState),
			open(nil, text("b")), next(nil), write(nil), sent(false, "text:hi"),
		)},
	} {
		var c Conn
		for i, step := range test.steps {
			if err := step.do(&c); err != step.wantErr {
				t.Fatalf("%s: step %d: %s: want error %v, got %v", test.name, i, step.name, step.wantErr, err)
			}
		}
	}
}

// within runs do, failing the test if it blocks.
func within(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { do(); close(done) }()
	select {
	case <-done:
	case <-time.After(testTimeout / 2):
		t.Fatal("blocked: " + what)
	}
}

func TestConnStalledPeer(t *testing.T) {
	t.Run("one frame", func(t *testing.T) { testConnStalledPeer(t, []byte("0123456789")) })
	t.Run("many frames", func(t *testing.T) { testConnStalledPeer(t, bytes.Repeat([]byte("0123456789"), 100)) })
}

// testConnStalledPeer has a peer that does not read. That is not to keep c from reading what it sends nor from answering it later.
func testConnStalledPeer(t *testing.T, msg []byte) {
	cl, sv := testPipe(t, 256)
	written := make(chan error, 1)
	go func() { written <- sv.WriteMessage(FrameBinary, msg) }()
	time.Sleep(10 * time.Millisecond) // Until blocked on the client.

	received := make(chan error, 1)
	go func() {
		_, err := sv.NextMessage()
		received <- err
		sv.NextMessage() // Receives the answer to the server's ping.
	}()
	var key uint32
	within(t, "server reading while it writes", func() {
		var err error
		if key, err = cl.Ping(); err != nil {
			t.Error(err)
		} else if err = cl.WriteMessage(FrameText, nil); err != nil {
			t.Error(err)
		} else if err = <-received; err != nil {
			t.Error(err)
		}
	})
	within(t, "ping while other writes", func() {
		if _, err := sv.Ping(); err != nil {
			t.Error(err)
		}
	})

	// Now that the client reads it gets the message and the pong owed meanwhile, which is the writer's to send: the reader is blocked.
	time.Sleep(10 * time.Millisecond)
	within(t, "client reading", func() {
		buf := make([]byte, 2*len(msg))
		n, _, err := cl.ReadMessage(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Errorf("message of %d bytes received as %d, %v", len(msg), n, err)
		}
		go cl.NextMessage()
		for done := false; !done && err == nil; time.Sleep(time.Millisecond) {
			done, err = cl.PingDone(key)
		}
		if err != nil {
			t.Error("ping unanswered:", err)
		}
	})
	if err := <-written; err != nil {
		t.Error(err)
	}
}

func TestConnDeadline(t *testing.T) {
	c := newTestConn(t, MinBufferSize)
	pipe, peer := net.Pipe()
	defer peer.Close()
	if err := c.OpenServer(pipe); err != nil {
		t.Fatal(err)
	}
	// Data received in part is not lost, be it of a header, message or control frame.
	var wire []byte
	for _, f := range []testFrame{part(FrameText, "hel"), ping("x"), frame(FrameContinuation, "lo")} {
		wire = f.append(wire, RoleClient)
	}
	go io.Copy(io.Discard, peer)
	var msg []byte
	var buf [64]byte
	op, err := FrameContinuation, error(nil)
	for i := range wire {
		c.SetReadDeadline(time.Now().Add(testTimeout))
		sent := make(chan struct{})
		go func() { peer.Write(wire[i : i+1]); c.SetReadDeadline(time.Unix(1, 0)); close(sent) }()
		for err = nil; err == nil; {
			var n int
			if op == FrameContinuation {
				op, err = c.NextMessage()
			} else {
				n, err = c.Read(buf[:])
				msg = append(msg, buf[:n]...)
			}
		}
		<-sent
		if err != io.EOF && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	}
	if op != FrameText || string(msg) != "hello" || err != io.EOF {
		t.Errorf("want hello, got %s %q, %v", op, msg, err)
	}
	// A write that failed can not be resumed.
	go io.Copy(io.Discard, peer)
	c.SetWriteDeadline(time.Unix(1, 0))
	err = c.WriteMessage(FrameText, []byte("a"))
	c.SetWriteDeadline(time.Time{})
	if !errors.Is(err, os.ErrDeadlineExceeded) || c.WriteMessage(FrameText, []byte("b")) != err {
		t.Error("want write deadline to end writing, got", err)
	}
}

// TestConnUnblock has calls blocked on the peer end when another goroutine wants them to.
func TestConnUnblock(t *testing.T) {
	for _, test := range []struct {
		name string
		do   func(c *Conn)
	}{
		{"reset", (*Conn).Reset},
		{"close", func(c *Conn) { c.SetWriteDeadline(time.Unix(1, 0)); c.Close() }},
	} {
		_, sv := testPipe(t, 256)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := sv.NextMessage(); err == nil {
				t.Error("message received from silent peer")
			}
		}()
		go func() {
			defer wg.Done()
			if err := sv.WriteMessage(FrameText, []byte("a")); err == nil {
				t.Error("message sent to peer not reading")
			}
		}()
		time.Sleep(10 * time.Millisecond)
		within(t, test.name, func() { test.do(sv); wg.Wait() })
	}
}

// TestConnInUse has an open Conn refuse to open again without waiting on its reader and writer, both blocked.
func TestConnInUse(t *testing.T) {
	for _, test := range []struct {
		name string
		do   func(c *Conn) error
	}{
		{"configure", func(c *Conn) error { return c.Configure(make([]byte, 256), make([]byte, 256), Config{}) }},
		{"open server", func(c *Conn) error { return c.OpenServer(new(testTransport)) }},
		{"open client", func(c *Conn) error { return c.OpenClient(new(testTransport), newTestRequest(512), sha1.New()) }},
	} {
		_, sv := testPipe(t, 256)
		go sv.NextMessage()
		go sv.WriteMessage(FrameText, []byte("a"))
		time.Sleep(10 * time.Millisecond)
		within(t, test.name, func() {
			if err := test.do(sv); err != lneto.ErrBadState {
				t.Errorf("%s: want error %v, got %v", test.name, lneto.ErrBadState, err)
			}
		})
	}
}

// TestConnConcurrent has both sides do everything they can at the same time, but ping each other when there is no buffering between
// them: both may then be blocked answering, as the documentation of Conn warns.
func TestConnConcurrent(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		cl, sv := testTCP(t, 200)
		testConnConcurrent(t, cl, sv, true, true)
	})
	t.Run("client pings", func(t *testing.T) {
		cl, sv := testPipe(t, 200)
		testConnConcurrent(t, cl, sv, true, false)
	})
	t.Run("server pings", func(t *testing.T) {
		cl, sv := testPipe(t, 200)
		testConnConcurrent(t, cl, sv, false, true)
	})
}

func testConnConcurrent(t *testing.T, cl, sv *Conn, clPings, svPings bool) {
	const writers, messages = 4, 100
	var writing, closing sync.WaitGroup
	for _, c := range []*Conn{cl, sv} {
		writing.Add(writers + 1)
		closing.Add(2)
		for w := range writers {
			go func() {
				defer writing.Done()
				for i := range messages {
					if err := c.WriteMessage(FrameBinary, bytes.Repeat([]byte{byte(w)}, 10*i)); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		go func() {
			defer writing.Done()
			if c == cl && !clPings || c == sv && !svPings {
				return
			}
			for range messages {
				key, err := c.Ping()
				for done := false; err == nil && !done; time.Sleep(time.Microsecond) {
					done, err = c.PingDone(key)
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
		go func() {
			defer closing.Done()
			writing.Wait() // Of both sides, since a Close frame ends writing for its receiver too.
			if err := c.CloseWrite(StatusNormalClosure, "bye"); err != nil && err != net.ErrClosed {
				t.Error(err)
			}
		}()
		go func() {
			defer closing.Done()
			buf := make([]byte, 10*messages)
			var last [writers]int // Messages of one writer arrive in order.
			for {
				n, _, err := c.ReadMessage(buf)
				if err == io.EOF {
					break
				} else if err != nil {
					t.Error(err)
					return
				} else if n == 0 {
					continue
				}
				w := buf[0]
				last[w]++
				if n != 10*last[w] || bytes.Count(buf[:n], buf[:1]) != n {
					t.Errorf("message %d of writer %d garbled", last[w], w)
				}
			}
			for w := range last {
				if last[w] != messages-1 {
					t.Errorf("want %d messages of writer %d, got %d", messages-1, w, last[w])
				}
			}
			if status, _ := c.CloseStatus(nil); status != StatusNormalClosure {
				t.Error("unexpected close status", status)
			}
		}()
	}
	within(t, "connection", closing.Wait)
}

func TestConnAllocs(t *testing.T) {
	cl, sv := newTestConn(t, 256), newTestConn(t, 256)
	clTr, svTr := testTransport{in: []byte(testResponse)}, testTransport{}
	if err := cl.OpenClient(&clTr, newTestRequest(512), sha1.New()); err != nil {
		t.Fatal(err)
	} else if err = sv.OpenServer(&svTr); err != nil {
		t.Fatal(err)
	}
	clTr.out = make([]byte, 0, 1024)
	svTr.out = make([]byte, 0, 1024)
	msg := make([]byte, 400)
	buf := make([]byte, 400)
	var err error
	check := func(e error) {
		if e != nil {
			err = e
		}
	}
	allocs := testing.AllocsPerRun(100, func() {
		clTr.out, svTr.out = clTr.out[:0], svTr.out[:0]
		_, e := cl.Ping()
		check(e)
		check(cl.WriteMessage(FrameBinary, msg))
		svTr.in = clTr.out
		_, _, e = sv.ReadMessage(buf)
		check(e)
		check(sv.WriteMessage(FrameText, msg))
		clTr.in = svTr.out
		_, _, e = cl.ReadMessage(buf)
		check(e)
	})
	if err != nil {
		t.Fatal(err)
	} else if allocs != 0 {
		t.Errorf("want no allocations exchanging messages, got %v", allocs)
	}

	// Opening connections again and again allocates nothing either.
	hdr, hash, request := newTestRequest(512), sha1.New(), []byte(testResponse)
	allocs = testing.AllocsPerRun(100, func() {
		cl.Reset()
		hdr.Reset(nil, 0)
		hdr.SetRequestTarget("/chat")
		hdr.Set("Host", "server.example.com")
		clTr.in, clTr.out = request, clTr.out[:0]
		check(cl.OpenClient(&clTr, hdr, hash))
	})
	if err != nil {
		t.Fatal(err)
	} else if allocs != 0 {
		t.Errorf("want no allocations opening a connection, got %v", allocs)
	}
}
