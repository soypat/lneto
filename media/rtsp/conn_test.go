package rtsp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

// cameraTransport is a Transport to a camera that answers within the calls of the client, so nothing ever blocks.
type cameraTransport struct {
	cam    *camera
	ring   internal.Ring
	step   int // Bytes received at a time.
	connID atomic.Uint32
	end    error // What waiting returns once the camera has no more to say.
	closed bool
	wdead  bool
}

func newCameraTransport(cam *camera, size, step int) *cameraTransport {
	return &cameraTransport{cam: cam, ring: internal.Ring{Buf: make([]byte, size)}, step: step, end: os.ErrDeadlineExceeded}
}

func (tr *cameraTransport) Generation() (uint32, *atomic.Uint32) { return 0, &tr.connID }
func (tr *cameraTransport) SizeInput() int                       { return tr.ring.Size() }
func (tr *cameraTransport) ReadDiscard(n int) (int, error)       { return tr.ring.ReadDiscard(n) }
func (tr *cameraTransport) LinearizeInput() bool                 { return tr.ring.LinearizeInput() }
func (tr *cameraTransport) BufferedData() (d0, d1 []byte, err error) {
	return tr.ring.BufferedData()
}

func (tr *cameraTransport) WaitInput(n int) error {
	if n > tr.ring.Size() {
		return lneto.ErrShortBuffer
	}
	for tr.ring.Buffered() < n {
		step := min(tr.step, len(tr.cam.out), tr.ring.Free())
		if step == 0 {
			return tr.end
		}
		tr.ring.Write(tr.cam.out[:step])
		tr.cam.out = tr.cam.out[step:]
	}
	return nil
}

func (tr *cameraTransport) Write(b []byte) (int, error) {
	if tr.wdead {
		return 0, os.ErrDeadlineExceeded
	}
	tr.cam.recv(b)
	return len(b), nil
}

func (tr *cameraTransport) Close() error                     { tr.closed = true; return nil }
func (tr *cameraTransport) SetDeadline(time.Time) error      { return nil }
func (tr *cameraTransport) SetReadDeadline(time.Time) error  { return nil }
func (tr *cameraTransport) SetWriteDeadline(time.Time) error { tr.wdead = true; return nil }

// openConn sets up an interleaved video track over tr.
func openConn(c *Conn, h *HandlerClient, tr *cameraTransport) (video *fakeTrack, err error) {
	video = interleavedTrack("video")
	tr.cam.sdp = testSession + testVideo
	err = h.Configure(testConfig(), ClientResources{Tracks: []Track{video}, StateBuf: make([]byte, 256), NumHeaderFields: 16})
	if err == nil {
		err = c.Configure(h, make([]byte, h.MinSendBuffer()))
	}
	if err == nil {
		err = c.Open(tr)
	}
	if err == nil {
		err = c.Wait()
	}
	return video, errors.Join(err, tr.cam.err)
}

func TestConn(t *testing.T) {
	for _, step := range []int{1 << 16, 100, 1} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			var c Conn
			var h HandlerClient
			cam := camera{challenges: []string{"Toy nonce"}}
			tr := newCameraTransport(&cam, testConfig().MaxMessage, step) // The least memory has messages wrap around it.
			video, err := openConn(&c, &h, tr)
			if err != nil {
				t.Fatal(err)
			}
			if err = c.Request(MethodPlay); err != nil {
				t.Fatal(err)
			} else if err = c.Wait(); err != nil {
				t.Fatal(err)
			}
			var want []string
			const numPackets = 50
			for i := range numPackets {
				media := fmt.Sprintf("packet %d of %0*d", i, 10*i, i)
				var hdr [SizeInterleaved]byte
				PutInterleaved(hdr[:], 0, uint16(len(media)))
				cam.out = append(append(cam.out, hdr[:]...), media...)
				want = append(want, media)
			}
			video.control.owed = []string{"report"}
			for err == nil {
				err = c.Recv()
			}
			if err != os.ErrDeadlineExceeded {
				t.Fatal(err)
			} else if !slices.Equal(video.got, want) {
				t.Errorf("want %q, got %q", want, video.got)
			}
			if !slices.Equal(cam.packets, []string{"1:report"}) {
				t.Errorf("got packets %q", cam.packets)
			}
			cam.requests = nil
			if err = c.Close(); err != nil || !tr.closed {
				t.Errorf("closed=%v: %v", tr.closed, err)
			} else if !slices.Equal(cam.requests, []string{"TEARDOWN " + testURL}) {
				t.Errorf("got requests %q", cam.requests)
			} else if cam.err != nil {
				t.Error(cam.err)
			}
		})
	}
}

func TestConnRecvErrors(t *testing.T) {
	for _, test := range []struct {
		name     string
		from     string // The camera.
		end      error
		want     error
		wantEnds bool // The connection can not go on.
	}{
		{name: "deadline", end: os.ErrDeadlineExceeded, want: os.ErrDeadlineExceeded},
		{name: "end", end: io.EOF, want: io.EOF},
		{name: "end within message", from: "RTSP/1.0 200", end: io.EOF, want: io.ErrUnexpectedEOF},
		{name: "end within packet", from: "$\x00\x00\x05med", end: io.EOF, want: io.ErrUnexpectedEOF},
		{name: "refused", from: "RTSP/1.0 454 Session Not Found\r\n\r\n", want: StatusSessionNotFound},
		{name: "malformed", from: "HTTP/1.1 200 OK\r\n\r\n", want: lneto.ErrInvalidField, wantEnds: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var c Conn
			var h HandlerClient
			var cam camera
			tr := newCameraTransport(&cam, 1024, 1<<16)
			if _, err := openConn(&c, &h, tr); err != nil {
				t.Fatal(err)
			} else if err = c.Request(MethodOptions); err != nil {
				t.Fatal(err)
			}
			cam.out = []byte(test.from)
			tr.end = test.end
			if err := c.Recv(); err != test.want {
				t.Errorf("want %v, got %v", test.want, err)
			}
			if ended := c.Err() != nil; ended != test.wantEnds {
				t.Errorf("want ended=%v, got %v", test.wantEnds, c.Err())
			}
			cam.requests = nil
			if err := c.Close(); err != nil || !tr.closed || len(cam.requests) != 1 {
				t.Errorf("want session ended and transport closed=%v, got %q,%v", tr.closed, cam.requests, err)
			}
		})
	}
}

func TestConnLifecycle(t *testing.T) {
	var c Conn
	var h, unconfigured HandlerClient
	var cam camera
	tr := newCameraTransport(&cam, 1024, 1<<16)
	buf := make([]byte, 4096)
	open := func(tr Transport) func() error { return func() error { return c.Open(tr) } }
	configure := func(h Handler, size int) func() error { return func() error { return c.Configure(h, buf[:size]) } }
	request := func() error { return c.Request(MethodOptions) }
	deadline := func() error { return c.SetReadDeadline(time.Time{}) }
	reset := func() error { c.Reset(); return nil }
	if err := h.Configure(testConfig(), ClientResources{Tracks: []Track{interleavedTrack("video")}, StateBuf: make([]byte, 256), NumHeaderFields: 16}); err != nil {
		t.Fatal(err)
	}
	stale := newCameraTransport(&cam, 1024, 1<<16)
	stale.connID.Add(1)
	for i, test := range []struct {
		op   func() error
		want error
	}{
		{c.Recv, lneto.ErrBadState}, {c.Wait, lneto.ErrBadState}, {request, lneto.ErrBadState}, {c.Close, lneto.ErrBadState}, {deadline, lneto.ErrBadState}, {c.Err, nil}, {reset, nil},
		{open(tr), lneto.ErrBadState},
		{configure(nil, 4096), lneto.ErrInvalidConfig}, {configure(&unconfigured, 4096), lneto.ErrInvalidConfig},
		{configure(&h, 16), lneto.ErrShortBuffer}, {configure(&h, 4096), nil},
		{open(nil), lneto.ErrInvalidConfig}, {open(stale), net.ErrClosed}, {open(newCameraTransport(&cam, 1023, 1)), lneto.ErrShortBuffer},
		{func() error { _, err := openConn(&c, &h, tr); return err }, nil},
		{open(tr), lneto.ErrBadState}, {configure(&h, 4096), lneto.ErrBadState}, {deadline, nil}, {c.Wait, nil},
		{func() error { tr.connID.Add(1); return nil }, nil}, // Another connection uses the transport now.
		{c.Recv, net.ErrClosed}, {c.Wait, net.ErrClosed}, {request, net.ErrClosed}, {c.Close, net.ErrClosed},
		{reset, nil}, {c.Recv, lneto.ErrBadState},
		{func() error {
			cam = camera{}
			tr = newCameraTransport(&cam, 1024, 1<<16)
			_, err := openConn(&c, &h, tr)
			return err
		}, nil},
		{c.Close, nil}, {c.Close, net.ErrClosed}, {c.Recv, net.ErrClosed}, {request, net.ErrClosed}, {c.Err, net.ErrClosed},
		{reset, nil}, {c.Err, nil},
		{func() error {
			cam = camera{}
			tr = newCameraTransport(&cam, 1024, 1<<16)
			_, err := openConn(&c, &h, tr)
			return err
		}, nil},
		{func() error { return c.SetWriteDeadline(time.Unix(1, 0)) }, nil},
		{request, os.ErrDeadlineExceeded}, {c.Close, os.ErrDeadlineExceeded}, {c.Close, net.ErrClosed},
	} {
		if err := test.op(); !errors.Is(err, test.want) {
			t.Fatalf("step %d: want %v, got %v", i, test.want, err)
		}
	}
	if !tr.closed {
		t.Error("want transport closed though it could not be written to")
	}
}

func TestConnAllocs(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("tinygo counts allocations differently")
	}
	var c Conn
	var h HandlerClient
	var cam camera
	tr := newCameraTransport(&cam, 1024, 1<<16)
	video, err := openConn(&c, &h, tr)
	if err != nil {
		t.Fatal(err)
	}
	server := quietTransport{cameraTransport: tr}
	c.Reset()
	if err = h.Configure(testConfig(), ClientResources{Tracks: []Track{&countTrack{fakeTrack: video}}, StateBuf: make([]byte, 256), NumHeaderFields: 16}); err != nil {
		t.Fatal(err)
	}
	cam = camera{sdp: cam.sdp}
	video.accepted = false
	if err = errors.Join(c.Open(&server), c.Wait()); err != nil {
		t.Fatal(err)
	}
	server.quiet = true
	const exchange = "$\x00\x00\x05mediaOPTIONS * RTSP/1.0\r\nCSeq: 5\r\n\r\nRTSP/1.0 200 OK\r\nSession: S3ss10n\r\n\r\n"
	allocs := testing.AllocsPerRun(100, func() {
		tr.ring.WriteString(exchange)
		err = errors.Join(c.Request(MethodOptions), c.Wait())
	})
	if err != nil {
		t.Fatal(err)
	} else if allocs != 0 {
		t.Errorf("want no allocations, got %v", allocs)
	}
}

// quietTransport discards writes once quiet, since the camera allocates.
type quietTransport struct {
	*cameraTransport
	quiet bool
}

func (tr *quietTransport) Write(b []byte) (int, error) {
	if tr.quiet {
		return len(b), nil
	}
	return tr.cameraTransport.Write(b)
}

// countTrack is a fakeTrack that does not keep packets.
type countTrack struct {
	*fakeTrack
	count int
}

func (tr *countTrack) Demux([]byte, int) error { tr.count++; return nil }
