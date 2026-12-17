package websocket

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/soypat/lneto"
)

// errTest is a check failed by a test's runner, as opposed to an error of what it tests.
type errTest string

func (err errTest) Error() string { return string(err) }

func (role Role) peer() Role { return RoleClient + RoleServer - role }

// testEntropy returns a different masking key each call, the first one being 0, or err.
type testEntropy struct {
	calls uint32
	err   error
}

func (ent *testEntropy) read(dst []byte) (int, error) {
	if ent.err != nil {
		return 0, ent.err
	}
	for i := range dst {
		dst[i] = byte(ent.calls * uint32(0x35+i))
	}
	ent.calls++
	return len(dst), nil
}

// testFrame is a frame the peer sends, right or wrong.
type testFrame struct {
	hdr      Header // PayloadLength and masking are set on sending.
	payload  string
	flipMask bool   // Masked if it should not be and the other way around.
	raw      string // Sent as is instead of the above.
}

func frame(typ FrameType, payload string) testFrame {
	return testFrame{hdr: Header{Type: typ, Fin: true}, payload: payload}
}

func text(payload string) testFrame { return frame(FrameText, payload) }
func ping(payload string) testFrame { return frame(FramePing, payload) }
func pong(payload string) testFrame { return frame(FramePong, payload) }
func raw(wire string) testFrame     { return testFrame{raw: wire} }

// part is a frame with more of its message to follow.
func part(typ FrameType, payload string) testFrame {
	f := frame(typ, payload)
	f.hdr.Fin = false
	return f
}

func closing(status StatusCode, reason string) testFrame {
	return frame(FrameClose, string(binary.BigEndian.AppendUint16(nil, uint16(status)))+reason)
}

func (f testFrame) append(dst []byte, from Role) []byte {
	if f.raw != "" {
		return append(dst, f.raw...)
	}
	f.hdr.PayloadLength = uint64(len(f.payload))
	if f.hdr.Masked = (from == RoleClient) != f.flipMask; f.hdr.Masked {
		f.hdr.MaskKey = 0xa2312434
	}
	var hdr [MaxHeaderSize]byte
	n, err := f.hdr.Put(hdr[:])
	if err != nil {
		panic(err)
	}
	dst = append(dst, hdr[:n]...)
	dst = append(dst, f.payload...)
	maskWS(f.hdr.MaskKey, dst[len(dst)-len(f.payload):])
	return dst
}

// describe returns the frames in wire as text, i.e. "pong:payload", checking they are masked if role is the one to.
func describe(wire []byte, from Role) (frames []string, err error) {
	for len(wire) > 0 {
		hdr, n, err := ParseHeader(wire)
		if err != nil {
			return frames, err
		} else if hdr.Masked != (from == RoleClient) {
			return frames, errTest("frame masked by server or not by client")
		}
		payload := bytes.Clone(wire[n : n+int(hdr.PayloadLength)])
		wire = wire[n+int(hdr.PayloadLength):]
		maskWS(hdr.MaskKey, payload)
		str := hdr.Type.String() + ":"
		if hdr.Type == FrameClose && len(payload) >= 2 {
			str += fmt.Sprintf("%d:", binary.BigEndian.Uint16(payload))
			payload = payload[2:]
		}
		frames = append(frames, str+string(payload))
	}
	return frames, nil
}

// recvTest has a Handler receive what a peer sends.
type recvTest struct {
	name       string
	role       Role // Of the Handler, RoleServer if unset.
	frames     []testFrame
	sendAtEnd  bool     // Sends what is owed once all is received and not as it goes.
	wantMsgs   []string // Messages received, i.e. "text:hello".
	wantSent   []string // Frames sent.
	wantStatus StatusCode
	wantReason string
	wantErr    error
}

func (test *recvTest) run(h *Handler, in arrival) error {
	role := test.role
	if role == roleUndefined {
		role = RoleServer
	}
	var wire []byte
	for _, f := range test.frames {
		wire = f.append(wire, role.peer())
	}
	in.sendAtEnd = test.sendAtEnd
	got, err := in.record(h, role, wire)
	if err != nil {
		return err
	} else if !slices.Equal(got.msgs, test.wantMsgs) {
		return fmt.Errorf("want messages %q, got %q", test.wantMsgs, got.msgs)
	} else if !slices.Equal(got.sent, test.wantSent) {
		return fmt.Errorf("want %q sent, got %q", test.wantSent, got.sent)
	} else if got.status != test.wantStatus || got.reason != test.wantReason {
		return fmt.Errorf("want status %d %q, got %d %q", test.wantStatus, test.wantReason, got.status, got.reason)
	}
	return got.err
}

// recording is what a Handler made of what it received.
type recording struct {
	msgs   []string
	sent   []string
	status StatusCode
	reason string
	err    error // That ended the Handler.
}

// arrival is how received bytes make it to a Handler: in a buffer of window bytes to which up to step are added whenever it needs more.
type arrival struct {
	window, step int
	sendAtEnd    bool
}

var allAtOnce = arrival{window: 1 << 30, step: 1 << 30}

// record has h receive wire as role. An error is a Handler misbehaving whatever it received.
func (in arrival) record(h *Handler, role Role, wire []byte) (got recording, _ error) {
	h.Reset()
	if err := h.Open(role); err != nil {
		return got, err
	}
	wire = bytes.Clone(wire) // Unmasked in place.
	var sent, msg []byte
	var msgType FrameType
	var sendBuf [MinBufferSize]byte
	for off, end := 0, 0; got.err == nil; {
		var n int
		var app []byte
		var op FrameType
		var done bool
		n, app, op, done, got.err = h.Recv(wire[off:end:end])
		isData := op == FrameText || op == FrameBinary
		if n < 0 || n > end-off || len(app) > n {
			return got, errTest("read past buffer")
		} else if !isData && (op != FrameContinuation || done || len(app) > 0) {
			return got, errTest("message data without type")
		} else if isData && len(msg) > 0 && op != msgType {
			return got, errTest("type changed within message")
		}
		if isData {
			msgType = op
		}
		msg = append(msg, app...)
		if done {
			got.msgs = append(got.msgs, op.String()+":"+string(msg))
			msg = msg[:0]
		}
		off += n
		if n == 0 && got.err == nil {
			if end == len(wire) {
				break
			} else if end-off == in.window {
				return got, errTest("no progress with a full buffer")
			}
			end = min(len(wire), off+in.window, end+in.step)
		}
		for !in.sendAtEnd || got.err != nil || off == len(wire) {
			n, err := h.Send(sendBuf[:])
			if err != nil {
				return got, err
			} else if n == 0 {
				break
			}
			sent = append(sent, sendBuf[:n]...)
		}
	}
	status, reason := h.CloseStatus()
	got.status, got.reason = status, string(reason)
	if got.err != nil {
		// What ended h is to last, whatever comes next.
		if _, _, _, _, again := h.Recv(text("more").append(nil, role.peer())); again != got.err {
			return got, fmt.Errorf("error %v followed by %v", got.err, again)
		} else if _, failure := got.err.(StatusCode); failure != (h.Err() != nil) {
			return got, fmt.Errorf("unexpected Err %v after %v", h.Err(), got.err)
		}
	}
	var err error
	got.sent, err = describe(sent, role)
	return got, err
}

func TestHandlerRecv(t *testing.T) {
	const sentProtocolError = "connection close:1002:"
	big := strings.Repeat("0123456789", 7000) // Takes a 64 bit length.
	maxControl := big[:MaxControlPayload]
	withRsv := func(f testFrame, rsv uint8) testFrame { f.hdr.Rsv = rsv; return f }
	flipMask := func(f testFrame) testFrame { f.flipMask = true; return f }
	// breaks is a peer breaking the protocol with its last frame.
	breaks := func(name string, frames ...testFrame) recvTest {
		return recvTest{name: name, frames: frames, wantErr: StatusProtocolError, wantSent: []string{sentProtocolError}}
	}
	// closes is a peer closing with a status to be sent back.
	closes := func(status StatusCode, reason string) recvTest {
		return recvTest{
			name: fmt.Sprintf("close %d", status), frames: []testFrame{closing(status, reason)},
			wantErr: io.EOF, wantStatus: status, wantReason: reason, wantSent: []string{fmt.Sprintf("connection close:%d:", status)},
		}
	}
	tests := []recvTest{
		{name: "nothing"},
		{name: "messages", frames: []testFrame{text("hello"), frame(FrameBinary, "\x00\xff")}, wantMsgs: []string{"text:hello", "binary:\x00\xff"}},
		{name: "messages to client", role: RoleClient, frames: []testFrame{text("hello"), text(big)}, wantMsgs: []string{"text:hello", "text:" + big}},
		{name: "empty message", frames: []testFrame{text(""), text("a")}, wantMsgs: []string{"text:", "text:a"}},
		{name: "large message", frames: []testFrame{text(big[:126]), text(big)}, wantMsgs: []string{"text:" + big[:126], "text:" + big}},
		{name: "fragments", frames: []testFrame{part(FrameText, "a"), part(FrameContinuation, "bcdef"), frame(FrameContinuation, "g"), text("h")},
			wantMsgs: []string{"text:abcdefg", "text:h"}},
		{name: "empty fragments", frames: []testFrame{part(FrameBinary, ""), part(FrameContinuation, "a"), frame(FrameContinuation, "")},
			wantMsgs: []string{"binary:a"}},
		// Control frames.
		{name: "ping", frames: []testFrame{ping("hello"), ping("")}, wantSent: []string{"pong:hello", "pong:"}},
		{name: "ping to client", role: RoleClient, frames: []testFrame{ping("hello")}, wantSent: []string{"pong:hello"}},
		{name: "largest ping", frames: []testFrame{ping(maxControl)}, wantSent: []string{"pong:" + maxControl}},
		{name: "ping between fragments", frames: []testFrame{part(FrameText, "a"), ping("x"), frame(FrameContinuation, "b")},
			wantMsgs: []string{"text:ab"}, wantSent: []string{"pong:x"}},
		{name: "pings unanswered", sendAtEnd: true, frames: []testFrame{ping("a"), ping("bc"), ping("d")}, wantSent: []string{"pong:d"}},
		{name: "unsolicited pong", frames: []testFrame{pong(""), pong("\x00\x00\x00\x01"), pong(maxControl), text("a")}, wantMsgs: []string{"text:a"}},
		// Close.
		closes(StatusNormalClosure, "bye"),
		closes(StatusGoingAway, ""),
		closes(StatusBadGateway, ""),
		closes(3000, ""),
		closes(4999, maxControl[2:]),
		{name: "close without status", frames: []testFrame{frame(FrameClose, "")}, wantErr: io.EOF,
			wantStatus: StatusNoStatusRcvd, wantSent: []string{"connection close:"}},
		{name: "close to client", role: RoleClient, frames: []testFrame{closing(StatusNormalClosure, "bye")}, wantErr: io.EOF,
			wantStatus: StatusNormalClosure, wantReason: "bye", wantSent: []string{"connection close:1000:"}},
		{name: "close in message", frames: []testFrame{part(FrameText, "a"), closing(StatusGoingAway, "")}, wantErr: io.EOF,
			wantStatus: StatusGoingAway, wantSent: []string{"connection close:1001:"}},
		{name: "close with ping unanswered", sendAtEnd: true, frames: []testFrame{ping("a"), closing(StatusGoingAway, "b")}, wantErr: io.EOF,
			wantStatus: StatusGoingAway, wantReason: "b", wantSent: []string{"connection close:1001:"}},
		breaks("close with half a status", frame(FrameClose, "\x03")),
		breaks("close 0", closing(0, "")),
		breaks("close 999", closing(999, "")),
		breaks("close reserved", closing(statusReserved, "")),
		breaks("close no status", closing(StatusNoStatusRcvd, "")),
		breaks("close abnormal", closing(StatusAbnormalClosure, "")),
		breaks("close TLS", closing(StatusTLSHandshake, "")),
		breaks("close 2999", closing(2999, "")),
		breaks("close 5000", closing(5000, "")),
		// Frames.
		breaks("reserved frame", frame(3, "")),
		breaks("reserved control frame", frame(11, "")),
		breaks("fragmented ping", part(FramePing, "")),
		breaks("ping too large", ping(big[:126])),
		breaks("extension bit 1", withRsv(text("a"), 0b100)),
		breaks("extension bit 3 of ping", withRsv(ping("a"), 0b001)),
		breaks("length negative", raw("\x82\xff\xff\xff\xff\xff\xff\xff\xff\xff")),
		breaks("unmasked to server", flipMask(text("a"))),
		breaks("unmasked ping to server", flipMask(ping("a"))),
		breaks("continues nothing", frame(FrameContinuation, "a")),
		breaks("message in message", part(FrameText, "a"), text("b")),
	}
	masked := breaks("masked to client", flipMask(text("a")))
	masked.role = RoleClient
	tests = append(tests, masked)

	var h Handler // Reused by all tests.
	var entropy testEntropy
	if err := h.Configure(Config{Entropy: entropy.read}); err != nil {
		t.Fatal(err)
	}
	for _, test := range tests {
		for _, in := range []arrival{
			allAtOnce,
			{window: MinBufferSize, step: MinBufferSize},
			{window: MinBufferSize, step: 1},
		} {
			if err := test.run(&h, in); err != test.wantErr {
				t.Errorf("%s: %d bytes at once: want error %v, got %v", test.name, in.step, test.wantErr, err)
			}
		}
	}
}

// sendTest has two Handlers send messages to each other from a buffer of bufSize bytes.
type sendTest struct {
	bufSize int
	parts   []int // Lengths of the pieces of a message.
}

func (test *sendTest) run(from, to *Handler) error {
	var wire, want, got []byte
	buf := make([]byte, test.bufSize)
	for i, size := range test.parts {
		p := make([]byte, size)
		for j := range p {
			p[j] = byte(i + j*7)
		}
		sealed := bytes.Clone(p)
		want = append(want, p...)
		for frames := 1; ; frames++ {
			n, np, err := from.Seal(buf, p, FrameBinary, i == len(test.parts)-1)
			if err != nil {
				return err
			} else if n <= np || n > len(buf) || np == 0 && len(p) > 0 {
				return errTest("no progress sealing")
			} else if frames > 1 && size+MaxHeaderSize <= len(buf) {
				return errTest("fragmented what fits")
			}
			wire = append(wire, buf[:n]...)
			p = p[np:]
			if len(p) == 0 {
				break
			}
		}
		if !bytes.HasSuffix(want, sealed) {
			return errTest("sealing modified argument")
		}
	}
	for {
		n, app, typ, done, err := to.Recv(wire)
		if err != nil {
			return err
		}
		got = append(got, app...)
		wire = wire[n:]
		if !done {
			if n == 0 {
				return errTest("message unfinished")
			}
			continue
		} else if typ != FrameBinary || len(wire) > 0 {
			return errTest("message finished early or of wrong type")
		} else if !bytes.Equal(got, want) {
			return errTest("message garbled")
		}
		return nil
	}
}

func TestHandlerSend(t *testing.T) {
	cl, sv, _ := testPair(t)
	tests := []sendTest{
		{bufSize: MinBufferSize, parts: []int{1, 0, 500, 0}}, // Fragments of the user's.
		{bufSize: 7, parts: []int{20}},
	}
	// Sizes around which the length of headers changes, of both messages and buffers.
	for _, bufSize := range []int{64, 123, 124, 126, 128, 129, 130, MinBufferSize, 133, 134, 256, 65531, 65535, 65536, 65540, 65544, 65550, 70000} {
		for _, size := range []int{0, 1, 125, 126, 127, 65535, 65536, 140000, bufSize - 14, bufSize - 8, bufSize - 6, bufSize - 4, bufSize - 2, bufSize} {
			tests = append(tests, sendTest{bufSize: bufSize, parts: []int{size}})
		}
	}
	for _, test := range tests {
		if err := test.run(cl, sv); err != nil {
			t.Fatalf("%+v client to server: %v", test, err)
		} else if err = test.run(sv, cl); err != nil {
			t.Fatalf("%+v server to client: %v", test, err)
		}
	}
}

// testPair returns Handlers connected to each other.
func testPair(t testing.TB) (cl, sv *Handler, entropy *testEntropy) {
	cl, sv, entropy = new(Handler), new(Handler), new(testEntropy)
	if err := errors.Join(cl.Configure(Config{Entropy: entropy.read}), cl.Open(RoleClient), sv.Open(RoleServer)); err != nil {
		t.Fatal(err)
	}
	return cl, sv, entropy
}

// relay has to receive the control frames owed by from.
func relay(from, to *Handler) error {
	var buf [MinBufferSize]byte
	for {
		n, err := from.Send(buf[:])
		if err != nil || n == 0 {
			return err
		}
		nr, _, _, _, err := to.Recv(buf[:n])
		if err != nil {
			return err
		} else if nr != n {
			return errTest("control frame not received whole")
		}
	}
}

func TestHandlerPing(t *testing.T) {
	cl, sv, _ := testPair(t)
	for _, role := range []Role{RoleClient, RoleServer} {
		pinger, ponger := cl, sv
		if role == RoleServer {
			pinger, ponger = sv, cl
		}
		// forge has pinger receive a pong for key that its peer made up.
		forge := func(key uint32) {
			payload := binary.BigEndian.AppendUint32(nil, key)
			if _, _, _, _, err := pinger.Recv(pong(string(payload)).append(nil, role.peer())); err != nil {
				t.Fatal(err)
			}
		}
		var last uint32
		for range 3 {
			forge(last + 1) // The next ping to start, which is not to be done because of it.
			forge(last + 2)
			first, err := pinger.PingStart()
			if err != nil {
				t.Fatal(err)
			}
			second, err := pinger.PingStart()
			if err != nil || first == second || first == last {
				t.Fatal("ping not started or with key repeated", last, first, second, err)
			}
			last = second
			if done, err := pinger.PingDone(first); done || err != nil {
				t.Fatal("ping done before sent", err)
			} else if _, err := pinger.PingDone(second + 1); err != lneto.ErrNoSuchResource {
				t.Fatal("unexpected error for key not started", err)
			}
			if err = errors.Join(relay(pinger, ponger), relay(ponger, pinger)); err != nil {
				t.Fatal(err)
			}
			forge(first) // Answered again after a later one.
			for _, key := range []uint32{first, second} {
				if done, err := pinger.PingDone(key); !done || err != nil {
					t.Error("ping not done after pong", err)
				}
			}
		}
	}
}

// TestHandlerLifecycle runs steps in order from the zero value, each with the error it returns.
func TestHandlerLifecycle(t *testing.T) {
	type step struct {
		name    string
		do      func(h *Handler) error
		wantErr error
	}
	var entropy testEntropy
	var buf [MinBufferSize]byte
	errEntropy := errors.New("no entropy")
	open := func(role Role, wantErr error) step {
		return step{"open " + role.String(), func(h *Handler) error { return h.Open(role) }, wantErr}
	}
	configure := func(wantErr error) step {
		return step{"configure", func(h *Handler) error { return h.Configure(Config{Entropy: entropy.read}) }, wantErr}
	}
	reset := step{"reset", func(h *Handler) error { h.Reset(); return nil }, nil}
	seal := func(typ FrameType, fin bool, wantErr error) step {
		return step{"seal " + typ.String(), func(h *Handler) error {
			_, _, err := h.Seal(buf[:], []byte("hi"), typ, fin)
			return err
		}, wantErr}
	}
	sealIn := func(size int, wantErr error) step {
		return step{"seal in short buffer", func(h *Handler) error {
			_, _, err := h.Seal(buf[:size], []byte("hi"), FrameText, true)
			return err
		}, wantErr}
	}
	recv := func(f testFrame, from Role, wantErr error) step {
		return step{"recv " + f.hdr.Type.String(), func(h *Handler) error {
			_, _, _, _, err := h.Recv(f.append(nil, from))
			return err
		}, wantErr}
	}
	send := func(size int, want string, wantErr error) step {
		return step{"send " + want, func(h *Handler) error {
			n, err := h.Send(buf[:size])
			if err != nil {
				return err
			}
			hdr, _, err := ParseHeader(buf[:n])
			if n == 0 && want == "" {
				return nil
			} else if err == nil && hdr.Type.String() != want {
				err = errTest("sent " + hdr.Type.String())
			}
			return err
		}, wantErr}
	}
	closeWith := func(status StatusCode, reason string, wantErr error) step {
		return step{"close", func(h *Handler) error {
			_, err := h.Close(buf[:], status, reason)
			return err
		}, wantErr}
	}
	pingStart := func(wantErr error) step {
		return step{"ping", func(h *Handler) error { _, err := h.PingStart(); return err }, wantErr}
	}
	failEntropy := func(err error) step {
		return step{"fail entropy", func(h *Handler) error { entropy.err = err; return nil }, nil}
	}
	const fromCl, fromSv = RoleClient, RoleServer
	bye := closing(StatusNormalClosure, "bye")

	for _, test := range []struct {
		name  string
		steps []step
	}{
		{name: "not open", steps: []step{
			seal(FrameText, true, lneto.ErrBadState), recv(text("a"), fromCl, lneto.ErrBadState), send(len(buf), "", lneto.ErrBadState),
			closeWith(StatusNormalClosure, "", lneto.ErrBadState), pingStart(lneto.ErrBadState), reset,
		}},
		{name: "open", steps: []step{
			open(roleUndefined, lneto.ErrInvalidConfig), open(RoleClient, lneto.ErrInvalidConfig), open(RoleServer, nil),
			open(RoleServer, lneto.ErrBadState), configure(lneto.ErrBadState), reset, configure(nil),
			open(RoleClient, nil), reset, open(RoleClient, nil), seal(FrameText, true, nil),
		}},
		{name: "seal", steps: []step{
			open(RoleServer, nil),
			seal(FramePing, true, lneto.ErrInvalidField), seal(FrameContinuation, true, lneto.ErrInvalidField),
			sealIn(0, lneto.ErrShortBuffer), sealIn(2, lneto.ErrShortBuffer), sealIn(3, nil), // First of two fragments.
			seal(FrameBinary, true, lneto.ErrBadState), seal(FrameText, false, nil), seal(FrameText, true, nil),
			seal(FrameBinary, true, nil),
		}},
		{name: "close first", steps: []step{
			open(RoleServer, nil), recv(ping("a"), fromCl, nil),
			closeWith(StatusNoStatusRcvd, "", lneto.ErrInvalidField), closeWith(StatusNormalClosure, strings.Repeat("a", 124), lneto.ErrInvalidLengthField),
			closeWith(StatusNormalClosure, strings.Repeat("a", 123), nil), closeWith(StatusNormalClosure, "", net.ErrClosed),
			seal(FrameText, true, net.ErrClosed), pingStart(net.ErrClosed), send(len(buf), "", nil),
			recv(text("b"), fromCl, nil), recv(ping("a"), fromCl, nil), send(len(buf), "", nil),
			recv(bye, fromCl, io.EOF), send(len(buf), "", nil), reset, open(RoleServer, nil), seal(FrameText, true, nil),
		}},
		{name: "peer closes first", steps: []step{
			configure(nil), open(RoleClient, nil), pingStart(nil), recv(bye, fromSv, io.EOF),
			seal(FrameText, true, net.ErrClosed), pingStart(net.ErrClosed),
			send(len(buf), "connection close", nil), send(len(buf), "", nil), closeWith(StatusNormalClosure, "", net.ErrClosed),
		}},
		{name: "close answers peer's", steps: []step{
			open(RoleServer, nil), recv(bye, fromCl, io.EOF),
			{"close", func(h *Handler) error {
				n, err := h.Close(buf[:], StatusGoingAway, "ignored")
				if sent, _ := describe(buf[:n], RoleServer); err == nil && !slices.Equal(sent, []string{"connection close:1000:"}) {
					return fmt.Errorf("unexpected answer %q", sent)
				}
				return err
			}, nil},
			send(len(buf), "", nil),
		}},
		{name: "peer breaks protocol", steps: []step{
			open(RoleServer, nil), recv(ping("a"), fromCl, nil), recv(frame(3, ""), fromCl, StatusProtocolError),
			seal(FrameText, true, StatusProtocolError), pingStart(StatusProtocolError),
			send(len(buf), "connection close", nil), send(len(buf), "", nil), reset, open(RoleServer, nil), recv(text("a"), fromCl, nil),
		}},
		{name: "retry", steps: []step{
			configure(nil), open(RoleClient, nil), recv(ping("a"), fromSv, nil),
			failEntropy(errEntropy), seal(FrameText, true, errEntropy), send(len(buf), "", errEntropy), closeWith(StatusGoingAway, "", errEntropy),
			failEntropy(nil), send(6, "", lneto.ErrShortBuffer), seal(FrameText, true, nil), send(7, "pong", nil), send(len(buf), "", nil),
			closeWith(StatusGoingAway, "", nil),
		}},
	} {
		var h Handler
		for i, step := range test.steps {
			if err := step.do(&h); err != step.wantErr {
				t.Fatalf("%s: step %d: %s: want error %v, got %v", test.name, i, step.name, step.wantErr, err)
			}
		}
	}
}

func TestHandlerAllocs(t *testing.T) {
	cl, sv, _ := testPair(t)
	msg := make([]byte, 64)
	var buf [MinBufferSize]byte
	var err error
	allocs := testing.AllocsPerRun(100, func() {
		n, _, serr := cl.Seal(buf[:], msg, FrameBinary, true)
		_, _, _, _, rerr := sv.Recv(buf[:n])
		_, perr := sv.PingStart()
		for _, e := range [...]error{serr, rerr, perr, relay(sv, cl), relay(cl, sv)} {
			if e != nil {
				err = e
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	} else if allocs != 0 {
		t.Errorf("want no allocations exchanging a message and a ping, got %v", allocs)
	}
}
