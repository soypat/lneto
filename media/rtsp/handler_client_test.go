package rtsp

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soypat/lneto"
)

const (
	testURL     = "rtsp://10.0.0.7/cam"
	testSession = "v=0\r\no=- 0 0 IN IP4 10.0.0.7\r\ns=-\r\nt=0 0\r\n"
	testVideo   = "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n"
	testAudio   = "m=audio 0 RTP/AVP 0\r\na=control:track2\r\n"
	testID      = "S3ss10n"
)

// fakeTrack accepts the media section starting with m= and the given text, and keeps what it receives.
type fakeTrack struct {
	fakeNode
	media    string
	refuse   error
	accepted bool
	control  fakeNode
}

func (tr *fakeTrack) Control() lneto.StackNode { return &tr.control }

func (tr *fakeTrack) Offer(section []byte) (bool, error) {
	if tr.accepted || !bytes.HasPrefix(section, []byte("m="+tr.media)) {
		return false, nil
	}
	tr.accepted = tr.refuse == nil
	return tr.accepted, tr.refuse
}

type fakeNode struct {
	port   uint16
	connID atomic.Uint32
	got    []string
	owed   []string
}

func (node *fakeNode) LocalPort() uint16            { return node.port }
func (node *fakeNode) Protocol() uint64             { return 0 }
func (node *fakeNode) ConnectionID() *atomic.Uint32 { return &node.connID }
func (node *fakeNode) Demux(carrierData []byte, frameOffset int) error {
	node.got = append(node.got, string(carrierData[frameOffset:]))
	return lneto.ErrPacketDrop // No concern of the connection.
}
func (node *fakeNode) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (n int, err error) {
	if len(node.owed) > 0 {
		n = copy(carrierData[offsetToFrame:], node.owed[0])
		node.owed = node.owed[1:]
	}
	return n, nil
}

func interleavedTrack(media string) *fakeTrack { return &fakeTrack{media: media} }

func udpTrack(media string, port uint16) *fakeTrack {
	tr := &fakeTrack{media: media}
	tr.port, tr.control.port = port, port+1
	return tr
}

// toyCredential answers "Toy" challenges with everything it was given, preferably strong ones.
type toyCredential struct{}

func (toyCredential) Rank(challenge []byte) int {
	switch {
	case bytes.HasPrefix(challenge, []byte("Toy strong")):
		return 2
	case bytes.HasPrefix(challenge, []byte("Toy ")):
		return 1
	}
	return 0
}
func (toyCredential) Overhead() int { return len("Toy ") + 20 + 2 }
func (toyCredential) Authorize(dst, challenge []byte, method string, uri []byte) (int, error) {
	auth := toyAuthorization(string(challenge), method, string(uri))
	if len(auth) > len(dst) {
		return 0, lneto.ErrShortBuffer
	}
	return copy(dst, auth), nil
}

func toyAuthorization(challenge, method, uri string) string {
	return "Toy " + strings.TrimPrefix(challenge, "Toy ") + "," + method + "," + uri
}

// camera is a RTSP server which answers requests and checks they are right.
type camera struct {
	sdp    string
	fields string // Extra fields of the DESCRIBE response.
	// challenges the camera refuses a request with each. Requests must answer the last one after.
	challenges []string
	// tamper modifies a response before it is sent.
	tamper func(method, response string) string

	out      []byte   // What the client is to receive.
	requests []string // Method and URI of those received.
	ranges   []string // Range of each of requests, "" if absent.
	packets  []string // Interleaved packets received.
	replies  []string // Responses received, less line ends.
	refused  int
	cseq     int
	setup    int
	udp      uint16
	err      error
}

func (cam *camera) fail(format string, args ...any) {
	if cam.err == nil {
		cam.err = fmt.Errorf("camera: "+format, args...)
	}
}

// field returns the value of a field of a message, "" if absent.
func field(msg, name string) string {
	_, value, _ := strings.Cut(msg, "\r\n"+name+": ")
	value, _, _ = strings.Cut(value, "\r\n")
	return value
}

// recv handles what the client wrote in one go.
func (cam *camera) recv(b []byte) {
	if b[0] == '$' {
		channel, packet, n, err := NextInterleaved(b)
		if err != nil || n != len(b) {
			cam.fail("bad interleaved packet %x: %v", b, err)
		}
		cam.packets = append(cam.packets, fmt.Sprintf("%d:%s", channel, packet))
		return
	}
	msg := string(b)
	if strings.HasPrefix(msg, "RTSP/1.0 ") {
		cam.replies = append(cam.replies, strings.ReplaceAll(strings.TrimSpace(msg), "\r\n", "|"))
		return
	}
	method, uri, _, err := ParseRequestLine(b)
	if err != nil || !strings.HasSuffix(msg, "\r\n\r\n") {
		cam.fail("bad request %q: %v", msg, err)
		return
	}
	cam.requests = append(cam.requests, fmt.Sprintf("%s %s", method, uri))
	cam.ranges = append(cam.ranges, field(msg, "Range"))
	cseq, err := strconv.Atoi(field(msg, "CSeq"))
	if err != nil || cseq <= cam.cseq {
		cam.fail("CSeq %d after %d: %v", cseq, cam.cseq, err)
	}
	cam.cseq = cseq
	if agent := field(msg, "User-Agent"); agent != "lneto" {
		cam.fail("bad user agent %q", agent)
	}
	wantSession := ""
	if cam.setup > 0 {
		wantSession = testID
	}
	if id := field(msg, "Session"); id != wantSession {
		cam.fail("%s: want session %q, got %q", method, wantSession, id)
	}
	if cam.refused < len(cam.challenges) {
		cam.refused++
		cam.respond(string(method), "401 Unauthorized", "WWW-Authenticate: Basic realm=\"x\"\r\nWWW-Authenticate: "+cam.challenges[cam.refused-1]+"\r\n", "")
		return
	}
	if last := len(cam.challenges) - 1; last >= 0 {
		if want, got := toyAuthorization(cam.challenges[last], string(method), string(uri)), field(msg, "Authorization"); got != want {
			cam.fail("%s: want authorization %q, got %q", method, want, got)
		}
	}
	switch MethodFromBytes(method) {
	case MethodDescribe:
		if accept := field(msg, "Accept"); accept != "application/sdp" {
			cam.fail("bad accept %q", accept)
		}
		cam.respond("DESCRIBE", "200 OK", "Content-Type: application/sdp\r\n"+cam.fields, cam.sdp)
	case MethodSetup:
		ts, err := ParseTransport([]byte(field(msg, "Transport")))
		if err != nil {
			cam.fail("bad transport %q: %v", field(msg, "Transport"), err)
		}
		if !ts.Interleaved {
			ts.ServerPort = 7000 + 2*uint16(cam.setup)
			ts.ServerControlPort = ts.ServerPort + 1
		}
		cam.setup++
		var buf [128]byte
		n, _ := ts.Put(buf[:])
		cam.respond("SETUP", "200 OK", "Session: "+testID+";timeout=30\r\nTransport: "+string(buf[:n])+"\r\n", "")
	case 0:
		cam.fail("unknown method %q", method)
	default:
		cam.respond(string(method), "200 OK", "Session: "+testID+"\r\n", "")
	}
}

func (cam *camera) respond(method, status, fields, body string) {
	response := fmt.Sprintf("RTSP/1.0 %s\r\nCSeq: %d\r\n%s", status, cam.cseq, fields)
	if body != "" {
		response += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	response += "\r\n" + body
	if cam.tamper != nil {
		response = cam.tamper(method, response)
	}
	cam.out = append(cam.out, response...)
}

// converse exchanges until neither side has anything to say. The client receives step bytes at a time.
func (cam *camera) converse(h *HandlerClient, step int) error {
	avail := 0
	for {
		dst := make([]byte, h.MinSendBuffer())
		n, err := h.Send(dst)
		if n > 0 {
			cam.recv(dst[:n])
			continue
		} else if err != nil {
			return err
		}
		avail = min(avail+step, len(cam.out))
		n, err = h.Recv(cam.out[:avail:avail])
		if n > avail {
			return fmt.Errorf("read %d of %d", n, avail)
		}
		cam.out = cam.out[n:]
		avail -= n
		if err != nil {
			return errors.Join(err, cam.err)
		} else if n == 0 && avail == len(cam.out) {
			return cam.err
		}
	}
}

func testConfig() Config {
	return Config{URL: testURL, UserAgent: "lneto", Credential: toyCredential{}, MaxMessage: 1024}
}

func openClient(h *HandlerClient, cam *camera, cfg Config, tracks ...Track) error {
	if err := h.Configure(cfg, ClientResources{Tracks: tracks, StateBuf: make([]byte, 256), NumHeaderFields: 16}); err != nil {
		return err
	}
	dst := make([]byte, h.MinSendBuffer())
	n, err := h.Open(dst)
	if err != nil {
		return err
	}
	cam.recv(dst[:n])
	return nil
}

// replace returns a tamper function that modifies responses to method.
func replace(method, old, new string) func(method, response string) string {
	return func(m, response string) string {
		if m != method {
			return response
		} else if !strings.Contains(response, old) {
			panic("nothing to replace in " + response)
		}
		return strings.Replace(response, old, new, 1)
	}
}

// challengeAlso returns a tamper function that adds challenges to a refusal, around the camera's own.
func challengeAlso(before, after string) func(method, response string) string {
	return func(_, response string) string {
		status, rest, refused := strings.Cut(response, "401 Unauthorized\r\n")
		if !refused {
			return response
		}
		const name = "WWW-Authenticate: "
		return status + "401 Unauthorized\r\n" + name + before + "\r\n" + strings.TrimSuffix(rest, "\r\n") + name + after + "\r\n\r\n"
	}
}

func TestHandlerClientSetup(t *testing.T) {
	const describe = "DESCRIBE " + testURL
	long := strings.Repeat("x", 250)
	for _, test := range []struct {
		name    string
		url     string // testURL if empty.
		cam     camera
		tracks  []Track // An interleaved video if nil.
		want    []string
		pending bool // The camera left the client waiting.
		wantErr error
	}{
		{
			name: "one track",
			cam:  camera{sdp: testSession + testVideo},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name:   "two tracks",
			cam:    camera{sdp: testSession + testAudio + testVideo},
			tracks: []Track{interleavedTrack("video"), udpTrack("audio", 5000)},
			want:   []string{describe, "SETUP " + testURL + "/track1", "SETUP " + testURL + "/track2", "PLAY " + testURL},
		},
		{
			name: "track of no interest",
			cam:  camera{sdp: testSession + testAudio + testVideo},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name:   "track refused among others",
			cam:    camera{sdp: testSession + testAudio + testVideo},
			tracks: []Track{&fakeTrack{media: "audio", refuse: lneto.ErrUnsupported}, interleavedTrack("video")},
			want:   []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "content base",
			cam:  camera{sdp: testSession + testVideo, fields: "Content-Base: rtsp://other/base/\r\n"},
			want: []string{describe, "SETUP rtsp://other/base/track1", "PLAY rtsp://other/base/"},
		},
		{
			name: "content location",
			cam:  camera{sdp: testSession + testVideo, fields: "Content-Location: rtsp://other/base\r\n"},
			want: []string{describe, "SETUP rtsp://other/base/track1", "PLAY rtsp://other/base"},
		},
		{
			name: "content base relative",
			cam:  camera{sdp: testSession + testVideo, fields: "Content-Base: base/\r\n"},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "control absolute",
			cam:  camera{sdp: testSession + "a=control:rtsp://other/all\r\nm=video 0 RTP/AVP 96\r\na=control:RTSP://other/1\r\n"},
			want: []string{describe, "SETUP RTSP://other/1", "PLAY rtsp://other/all"},
		},
		{
			name: "control rooted",
			url:  "rtsp://10.0.0.7/",
			cam:  camera{sdp: testSession + "m=video 0 RTP/AVP 96\r\na=control:/1\r\n"},
			want: []string{"DESCRIBE rtsp://10.0.0.7/", "SETUP rtsp://10.0.0.7//1", "PLAY rtsp://10.0.0.7/"},
		},
		{
			name: "control of session relative",
			cam:  camera{sdp: testSession + "a=control:all\r\n" + testVideo},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL + "/all"},
		},
		{
			name: "control star",
			cam:  camera{sdp: testSession + "a=control:*\r\nm=video 0 RTP/AVP 96\r\na=control:*\r\n"},
			want: []string{describe, "SETUP " + testURL, "PLAY " + testURL},
		},
		{
			name: "control absent",
			cam:  camera{sdp: testSession + "m=video 0 RTP/AVP 96\r\n"},
			want: []string{describe, "SETUP " + testURL, "PLAY " + testURL},
		},
		{
			name: "challenged",
			cam:  camera{sdp: testSession + testVideo, challenges: []string{"Toy nonce1"}},
			want: []string{describe, describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "challenged after tab",
			cam: camera{sdp: testSession + testVideo, challenges: []string{"Toy nonce1"}, tamper: func(_, response string) string {
				return strings.Replace(response, "CSeq: ", "Server:\tx\r\nCSeq: ", 1)
			}},
			want: []string{describe, describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "challenged weaker first",
			cam:  camera{sdp: testSession + testVideo, challenges: []string{"Toy strong"}, tamper: challengeAlso("Toy weak", "")},
			want: []string{describe, describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "challenged weaker last",
			cam:  camera{sdp: testSession + testVideo, challenges: []string{"Toy strong"}, tamper: challengeAlso("", "Toy weak")},
			want: []string{describe, describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "challenged equally",
			cam:  camera{sdp: testSession + testVideo, challenges: []string{"Toy nonce1"}, tamper: challengeAlso("", "Toy nonce2")},
			want: []string{describe, describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "continue",
			cam: camera{sdp: testSession + testVideo, tamper: func(method, response string) string {
				cseq := field(response, "CSeq")
				return "RTSP/1.0 100 Continue\r\nCSeq: " + cseq + "\r\n\r\n" + response
			}},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "blank lines between messages",
			cam:  camera{sdp: testSession + testVideo, tamper: func(method, response string) string { return "\r\n\r\n" + response }},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "response to another request",
			cam: camera{sdp: testSession + testVideo, tamper: func(method, response string) string {
				return "RTSP/1.0 404 Not Found\r\nCSeq: 77\r\n\r\n" + response
			}},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name: "response without CSeq",
			cam:  camera{sdp: testSession + testVideo, tamper: func(_, response string) string { return strings.Replace(response, "CSeq", "X", 1) }},
			want: []string{describe, "SETUP " + testURL + "/track1", "PLAY " + testURL},
		},
		{
			name:    "only response to another request",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "CSeq: ", "CSeq: 7")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			pending: true,
		},
		{
			name:    "challenged again",
			cam:     camera{challenges: []string{"Toy nonce1", "Toy nonce2"}, tamper: replace("DESCRIBE", "", "")},
			want:    []string{describe, describe},
			wantErr: StatusUnauthorized,
		},
		{
			name:    "challenge not accepted",
			cam:     camera{challenges: []string{"Digest nonce1"}},
			want:    []string{describe},
			wantErr: StatusUnauthorized,
		},
		{
			name:    "challenge too long",
			cam:     camera{challenges: []string{"Toy " + long + "nonce"}},
			want:    []string{describe},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "not found",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "200 OK", "404 Not Found")},
			want:    []string{describe},
			wantErr: StatusNotFound,
		},
		{
			name:    "redirected",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "200 OK", "302 Moved Temporarily")},
			want:    []string{describe},
			wantErr: StatusMovedTemporarily,
		},
		{
			name:    "transport refused",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "200 OK", "461 Unsupported Transport")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: StatusUnsupportedTransport,
		},
		{
			name:    "no track accepts",
			cam:     camera{sdp: testSession + testAudio},
			want:    []string{describe},
			wantErr: errNoTrack,
		},
		{
			name:    "track refuses",
			cam:     camera{sdp: testSession + testVideo},
			tracks:  []Track{&fakeTrack{media: "video", refuse: lneto.ErrUnsupported}},
			want:    []string{describe},
			wantErr: lneto.ErrUnsupported,
		},
		{name: "no description", want: []string{describe}, wantErr: lneto.ErrInvalidField},
		{name: "bad description", cam: camera{sdp: "v=0\r\n\x00\r\n"}, want: []string{describe}, wantErr: lneto.ErrInvalidField},
		{
			name:    "control with space",
			cam:     camera{sdp: testSession + "m=video 0 RTP/AVP 96\r\na=control:1 RTSP/1.0\r\n"},
			want:    []string{describe},
			wantErr: lneto.ErrInvalidField,
		},
		{
			name:    "control with control byte",
			cam:     camera{sdp: testSession + "m=video 0 RTP/AVP 96\r\na=control:1\x01\r\n"},
			want:    []string{describe},
			wantErr: lneto.ErrInvalidField,
		},
		{
			name:    "control too long",
			cam:     camera{sdp: testSession + "a=control:" + long + "\r\nm=video 0 RTP/AVP 96\r\na=control:" + long + "\r\n"},
			want:    []string{describe},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "session with space",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "Session: ", "Session: a ")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrInvalidField,
		},
		{
			name:    "session missing",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "Session: ", "X: ")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrInvalidField,
		},
		{
			name:    "session too long",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "Session: ", "Session: "+long)},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "transport missing",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "Transport: ", "X: ")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrInvalidField,
		},
		{
			name:    "transport not asked for",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "RTP/AVP/TCP;", "RTP/AVP;client_port=5000;")},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrMismatch,
		},
		{
			name:    "port not asked for",
			cam:     camera{sdp: testSession + testVideo, tamper: replace("SETUP", "client_port=5000-5001", "client_port=5002-5003")},
			tracks:  []Track{udpTrack("video", 5000)},
			want:    []string{describe, "SETUP " + testURL + "/track1"},
			wantErr: lneto.ErrMismatch,
		},
		{
			name: "channel taken",
			cam: camera{sdp: testSession + testVideo + testAudio, tamper: func(method, response string) string {
				return strings.Replace(response, "interleaved=2-3", "interleaved=1-2", 1)
			}},
			tracks:  []Track{interleavedTrack("video"), interleavedTrack("audio")},
			want:    []string{describe, "SETUP " + testURL + "/track1", "SETUP " + testURL + "/track2"},
			wantErr: lneto.ErrMismatch,
		},
		{
			name:    "body too large",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "Content-Length: 5", "Content-Length: 5000")},
			want:    []string{describe},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "body overflows",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "Content-Length: 5", "Content-Length: 18446744073709551615")},
			want:    []string{describe},
			wantErr: errAny,
		},
		{
			name:    "body negative",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "Content-Length: 5", "Content-Length: -5")},
			want:    []string{describe},
			wantErr: errAny,
		},
		{
			name:    "fields too large",
			cam:     camera{sdp: "v=0\r\n", fields: "X: " + strings.Repeat(long, 5)},
			want:    []string{describe},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "too many fields",
			cam:     camera{sdp: "v=0\r\n", fields: strings.Repeat("X: y\r\n", 20)},
			want:    []string{describe},
			wantErr: errAny,
		},
		{
			name:    "first line too large",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "200 OK", "200 "+strings.Repeat(long, 5))},
			want:    []string{describe},
			wantErr: lneto.ErrBufferFull,
		},
		{
			name:    "not RTSP",
			cam:     camera{sdp: "v=0\r\n", tamper: replace("DESCRIBE", "RTSP/1.0", "HTTP/1.1")},
			want:    []string{describe},
			wantErr: lneto.ErrInvalidField,
		},
	} {
		for _, step := range []int{1 << 16, 1} {
			t.Run(test.name+"/"+strconv.Itoa(step), func(t *testing.T) {
				cfg := testConfig()
				if test.url != "" {
					cfg.URL = test.url
				}
				tracks := []Track{interleavedTrack("video")}
				if test.tracks != nil {
					tracks = nil
					for _, tr := range test.tracks { // Each run needs its own.
						fake := tr.(*fakeTrack)
						fresh := &fakeTrack{media: fake.media, refuse: fake.refuse}
						fresh.port, fresh.control.port = fake.port, fake.control.port
						tracks = append(tracks, fresh)
					}
				}
				cam := test.cam
				var h HandlerClient
				if err := openClient(&h, &cam, cfg, tracks...); err != nil {
					t.Fatal(err)
				}
				err := cam.converse(&h, step)
				if cam.err != nil {
					t.Fatal(cam.err)
				} else if !isError(err, test.wantErr) {
					t.Errorf("want error %v, got %v", test.wantErr, err)
				} else if !isError(h.Err(), test.wantErr) {
					t.Errorf("want ended by %v, got %v", test.wantErr, h.Err())
				} else if err == nil && h.Pending() != test.pending {
					t.Errorf("want pending %v", test.pending)
				}
				if err == nil && !test.pending {
					if err = h.Request(MethodPlay); err != nil {
						t.Error(err)
					} else if err = cam.converse(&h, step); err != nil || h.Pending() {
						t.Errorf("PLAY pending=%v: %v", h.Pending(), err)
					}
				}
				if !slices.Equal(cam.requests, test.want) {
					t.Errorf("want requests %q, got %q", test.want, cam.requests)
				}
			})
		}
	}
}

// errAny stands for errors not of this package.
var errAny = errors.New("any error")

func isError(err, want error) bool {
	return errors.Is(err, want) || want == errAny && err != nil
}

// openTestClient sets up an interleaved video and UDP audio track.
func openTestClient(h *HandlerClient, cam *camera) (video, audio *fakeTrack, err error) {
	video, audio = interleavedTrack("video"), udpTrack("audio", 5000)
	cam.sdp = testSession + testVideo + testAudio
	if err = openClient(h, cam, testConfig(), video, audio); err == nil {
		err = cam.converse(h, 1<<16)
	}
	return video, audio, err
}

func TestHandlerClientSession(t *testing.T) {
	var h HandlerClient
	var cam camera
	if h.SessionTimeout() != 0 {
		t.Error("want no timeout without session")
	}
	if _, _, err := openTestClient(&h, &cam); err != nil {
		t.Fatal(err)
	}
	if timeout := h.SessionTimeout(); timeout != 30*time.Second {
		t.Errorf("got timeout %s", timeout)
	}
	if _, _, ok := h.RemotePorts(0); ok {
		t.Error("want no ports for interleaved track")
	}
	if media, control, ok := h.RemotePorts(1); !ok || media != 7002 || control != 7003 {
		t.Errorf("got ports %d,%d,%v", media, control, ok)
	}
	for _, track := range []int{-1, 2} {
		if _, _, ok := h.RemotePorts(track); ok {
			t.Errorf("want no ports for track %d", track)
		}
	}
}

func TestHandlerClientRequest(t *testing.T) {
	for _, test := range []struct {
		name    string
		method  Method
		tamper  func(method, response string) string
		expire  string // New challenge the camera demands.
		want    []string
		wantErr error
	}{
		{name: "play", method: MethodPlay, want: []string{"PLAY " + testURL}},
		{name: "pause", method: MethodPause, want: []string{"PAUSE " + testURL}},
		{name: "options", method: MethodOptions, want: []string{"OPTIONS " + testURL}},
		{name: "get parameter", method: MethodGetParameter, want: []string{"GET_PARAMETER " + testURL}},
		{name: "refused", method: MethodOptions, tamper: replace("OPTIONS", "200 OK", "454 Session Not Found"), want: []string{"OPTIONS " + testURL}, wantErr: StatusSessionNotFound},
		{name: "challenge expired", method: MethodOptions, expire: "Toy nonce2", want: []string{"OPTIONS " + testURL, "OPTIONS " + testURL}},
		{name: "challenge never met", method: MethodOptions, expire: "Digest nonce2", want: []string{"OPTIONS " + testURL}, wantErr: StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			var h HandlerClient
			cam := camera{challenges: []string{"Toy nonce1"}}
			if _, _, err := openTestClient(&h, &cam); err != nil {
				t.Fatal(err)
			}
			cam.requests = nil
			cam.tamper = test.tamper
			if test.expire != "" {
				cam.challenges = append(cam.challenges, test.expire)
			}
			if err := h.Request(test.method); err != nil {
				t.Fatal(err)
			} else if err = h.Request(test.method); err != lneto.ErrExhausted {
				t.Errorf("want %v while pending, got %v", lneto.ErrExhausted, err)
			}
			if err := cam.converse(&h, 1<<16); !errors.Is(err, test.wantErr) {
				t.Errorf("want %v, got %v", test.wantErr, err)
			}
			if h.Pending() || h.Err() != nil {
				t.Errorf("want client to go on, got pending=%v err=%v", h.Pending(), h.Err())
			}
			if !slices.Equal(cam.requests, test.want) {
				t.Errorf("want requests %q, got %q", test.want, cam.requests)
			}
			cam.tamper, cam.challenges = nil, nil
			err := h.Request(MethodOptions)
			err = errors.Join(err, cam.converse(&h, 1<<16))
			if err != nil {
				t.Errorf("next request: %v", err)
			}
		})
	}
}

// TestHandlerClientRange checks that media is started from its beginning, once: a range would rewind it when resumed.
func TestHandlerClientRange(t *testing.T) {
	const start = "npt=0.000-"
	var h HandlerClient
	for connection := range 2 {
		var cam camera
		if _, _, err := openTestClient(&h, &cam); err != nil {
			t.Fatal(err)
		}
		for _, r := range cam.ranges {
			if r != "" {
				t.Errorf("want no range while setting up, got %q", cam.ranges)
			}
		}
		for i, test := range []struct {
			method  Method
			tamper  func(method, response string) string
			expire  string // New challenge the camera demands.
			want    []string
			wantErr error
		}{
			{method: MethodOptions, want: []string{""}},
			{method: MethodPlay, tamper: replace("PLAY", "200 OK", "503 Service Unavailable"), want: []string{start}, wantErr: StatusServiceUnavailable},
			{method: MethodPlay, expire: "Toy nonce", want: []string{start, start}},
			{method: MethodPause, want: []string{""}},
			{method: MethodPlay, want: []string{""}},
			{method: MethodGetParameter, want: []string{""}},
		} {
			cam.ranges = nil
			cam.tamper = test.tamper
			if test.expire != "" {
				cam.challenges = append(cam.challenges, test.expire)
			}
			err := h.Request(test.method)
			if err == nil {
				err = cam.converse(&h, 1<<16)
			}
			if !isError(err, test.wantErr) {
				t.Errorf("connection %d, request %d: want error %v, got %v", connection, i, test.wantErr, err)
			}
			if !slices.Equal(cam.ranges, test.want) {
				t.Errorf("connection %d, request %d, %s: want ranges %q, got %q", connection, i, test.method, test.want, cam.ranges)
			}
		}
		h.Reset()
	}
}

func TestHandlerClientPackets(t *testing.T) {
	for _, step := range []int{1 << 16, 1} {
		var h HandlerClient
		var cam camera
		video, audio, err := openTestClient(&h, &cam)
		if err != nil {
			t.Fatal(err)
		}
		if err = h.Request(MethodPlay); err != nil {
			t.Fatal(err)
		}
		packet := func(channel uint8, data string) {
			var hdr [SizeInterleaved]byte
			PutInterleaved(hdr[:], channel, uint16(len(data)))
			cam.out = append(append(cam.out, hdr[:]...), data...)
		}
		packet(0, "before PLAY is answered")
		if err = cam.converse(&h, step); err != nil {
			t.Fatal(err)
		}
		packet(1, "control")
		packet(0, "")
		packet(0, strings.Repeat("large", 1024))
		packet(200, "channel of nobody")
		packet(0, "RTSP/1.0 200 OK")
		cam.out = append(cam.out, "OPTIONS * RTSP/1.0\r\nCSeq: 5\r\n\r\n"...)
		packet(0, "last")
		cam.out = append(cam.out, "ANNOUNCE rtsp://10.0.0.7/cam RTSP/1.0\r\nCSeq: 6\r\nContent-Length: 5\r\n\r\nv=0\r\n"...)
		video.control.owed = []string{"report"}
		audio.control.owed = []string{"travels over UDP"}
		if err = cam.converse(&h, step); err != nil {
			t.Fatal(err)
		}
		if want := []string{"before PLAY is answered", "", "RTSP/1.0 200 OK", "last"}; !slices.Equal(video.got, want) {
			t.Errorf("want media %q, got %q", want, video.got)
		}
		if want := []string{"control"}; !slices.Equal(video.control.got, want) {
			t.Errorf("want control %q, got %q", want, video.control.got)
		}
		if len(audio.got) > 0 || len(audio.control.got) > 0 || len(audio.control.owed) != 1 {
			t.Errorf("want UDP track left alone, got %q,%q", audio.got, audio.control.got)
		}
		if want := []string{"1:report"}; !slices.Equal(cam.packets, want) {
			t.Errorf("want camera to receive %q, got %q", want, cam.packets)
		}
		if want := []string{"RTSP/1.0 200 OK|CSeq: 5", "RTSP/1.0 501 Not Implemented|CSeq: 6"}; !slices.Equal(cam.replies, want) {
			t.Errorf("want replies %q, got %q", want, cam.replies)
		}
	}
}

func TestHandlerClientClose(t *testing.T) {
	const teardown = "TEARDOWN " + testURL
	for _, test := range []struct {
		name string
		open func(h *HandlerClient, cam *camera) error
		want []string // Requests after Close.
	}{
		{name: "describing", open: func(h *HandlerClient, cam *camera) error {
			return openClient(h, cam, testConfig(), interleavedTrack("video"))
		}},
		{name: "set up", want: []string{teardown}, open: func(h *HandlerClient, cam *camera) error {
			_, _, err := openTestClient(h, cam)
			return err
		}},
		{name: "request unanswered", want: []string{teardown}, open: func(h *HandlerClient, cam *camera) error {
			_, _, err := openTestClient(h, cam)
			err = errors.Join(err, h.Request(MethodPlay))
			_, err2 := h.Send(make([]byte, h.MinSendBuffer()))
			return errors.Join(err, err2)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var h HandlerClient
			var cam camera
			if err := test.open(&h, &cam); err != nil {
				t.Fatal(err)
			}
			cam.requests, cam.out = nil, nil
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
			for {
				dst := make([]byte, h.MinSendBuffer())
				n, err := h.Send(dst)
				if n == 0 {
					if err != net.ErrClosed {
						t.Errorf("want %v once closed, got %v", net.ErrClosed, err)
					}
					break
				}
				cam.recv(dst[:n])
			}
			if cam.err != nil {
				t.Error(cam.err)
			}
			if !slices.Equal(cam.requests, test.want) {
				t.Errorf("want requests %q, got %q", test.want, cam.requests)
			}
			if _, err := h.Recv([]byte("RTSP/1.0 200 OK\r\n\r\n")); err != net.ErrClosed {
				t.Errorf("want %v, got %v", net.ErrClosed, err)
			}
			if h.Err() != net.ErrClosed || h.Pending() {
				t.Errorf("want closed, got pending=%v err=%v", h.Pending(), h.Err())
			}
		})
	}
}

func TestHandlerClientLifecycle(t *testing.T) {
	var h HandlerClient
	var cam camera
	dst := make([]byte, 4096)
	configure := func(modify func(cfg *Config, res *ClientResources)) func() error {
		return func() error {
			cfg := testConfig()
			res := ClientResources{Tracks: []Track{interleavedTrack("video")}, StateBuf: make([]byte, 256), NumHeaderFields: 16}
			modify(&cfg, &res)
			return h.Configure(cfg, res)
		}
	}
	valid := configure(func(*Config, *ClientResources) {})
	url := func(url string) func() error {
		return configure(func(cfg *Config, _ *ClientResources) { cfg.URL = url })
	}
	open := func() error { _, err := h.Open(dst); return err }
	openShort := func() error { _, err := h.Open(dst[:20]); return err }
	send := func() error { _, err := h.Send(dst); return err }
	recv := func() error { _, err := h.Recv([]byte("RTSP/1.0 404 Not Found\r\n\r\n")); return err }
	request := func() error { return h.Request(MethodPlay) }
	closeClient := func() error { return h.Close() }
	errReason := func() error { return h.Err() }
	reset := func() error { h.Reset(); return nil }
	for i, test := range []struct {
		op   func() error
		want error
	}{
		{open, lneto.ErrBadState}, {send, lneto.ErrBadState}, {recv, lneto.ErrBadState}, {request, lneto.ErrBadState}, {closeClient, lneto.ErrBadState}, {errReason, nil}, {reset, nil},
		{url(""), lneto.ErrInvalidConfig}, {url("http://10.0.0.7/"), lneto.ErrInvalidConfig}, {url("rtsp://"), lneto.ErrInvalidConfig},
		{url("rtsp://10.0.0.7/a b"), lneto.ErrInvalidConfig}, {url("rtsp://10.0.0.7/\r\n"), lneto.ErrInvalidConfig},
		{url("rtsp://user:password@10.0.0.7/"), lneto.ErrInvalidConfig}, {url("rtsp://10.0.0.7/a@b"), nil},
		{configure(func(cfg *Config, _ *ClientResources) { cfg.UserAgent = "a\r\nb" }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config, _ *ClientResources) { cfg.MaxMessage = 511 }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config, _ *ClientResources) { cfg.MaxMessage = 65536 }), lneto.ErrInvalidConfig},
		{configure(func(_ *Config, res *ClientResources) { res.Tracks = nil }), lneto.ErrInvalidConfig},
		{configure(func(_ *Config, res *ClientResources) { res.Tracks[0] = nil }), lneto.ErrInvalidConfig},
		{configure(func(_ *Config, res *ClientResources) { res.StateBuf = res.StateBuf[:255] }), lneto.ErrInvalidConfig},
		{configure(func(_ *Config, res *ClientResources) { res.NumHeaderFields = 7 }), lneto.ErrInvalidConfig},
		{valid, nil},
		{send, lneto.ErrBadState}, {recv, lneto.ErrBadState}, {request, lneto.ErrBadState}, {closeClient, lneto.ErrBadState},
		{openShort, lneto.ErrShortBuffer}, {open, nil}, {open, lneto.ErrBadState}, {valid, lneto.ErrBadState},
		{request, lneto.ErrBadState}, {errReason, nil},
		{recv, StatusNotFound}, {errReason, StatusNotFound}, {recv, StatusNotFound}, {send, StatusNotFound}, {request, lneto.ErrBadState},
		{closeClient, nil}, {errReason, net.ErrClosed}, {closeClient, net.ErrClosed}, {recv, net.ErrClosed}, {open, lneto.ErrBadState},
		{reset, nil}, {errReason, nil}, {open, nil}, {reset, nil}, {valid, nil},
		{func() error { _, _, err := openTestClient(&h, &cam); return err }, nil},
	} {
		if err := test.op(); !errors.Is(err, test.want) {
			t.Fatalf("step %d: want %v, got %v", i, test.want, err)
		}
	}
	for _, m := range []Method{0, MethodDescribe, MethodSetup, MethodTeardown, MethodRecord, MethodRecord + 1} {
		if err := h.Request(m); err != lneto.ErrUnsupported {
			t.Errorf("%s: want %v, got %v", m, lneto.ErrUnsupported, err)
		}
	}
}

// FuzzHandlerClientRecv reads data as the server's side of the connection, split where told.
func FuzzHandlerClientRecv(f *testing.F) {
	var cam camera
	var h HandlerClient
	var stream []byte
	cam.tamper = func(_, response string) string {
		stream = append(stream, response...)
		return response
	}
	cam.challenges = []string{"Toy nonce"}
	if _, _, err := openTestClient(&h, &cam); err != nil {
		f.Skip(err)
	}
	stream = append(stream, "$\x00\x00\x05mediaOPTIONS * RTSP/1.0\r\nCSeq: 5\r\n\r\n"...)
	f.Add(stream, uint8(7))
	f.Fuzz(func(t *testing.T, data []byte, step uint8) {
		var h HandlerClient
		cfg := testConfig()
		video, audio := interleavedTrack("video"), udpTrack("audio", 5000)
		if err := openClient(&h, new(camera), cfg, video, audio); err != nil {
			t.Fatal(err)
		}
		avail := 0
		for {
			for {
				dst := make([]byte, h.MinSendBuffer())
				n, err := h.Send(dst)
				if err == lneto.ErrShortBuffer {
					t.Fatal("minimum buffer is short")
				} else if n == 0 {
					break
				}
				end := bytes.Index(dst[:n], []byte("\r\n\r\n"))
				if dst[0] != '$' && end != n-4 {
					t.Fatalf("server made us send %q", dst[:n])
				}
			}
			avail = min(avail+int(step)+1, len(data))
			n, err := h.Recv(data[:avail:avail])
			if n < 0 || n > avail {
				t.Fatalf("read %d of %d", n, avail)
			}
			data = data[n:]
			avail -= n
			if n == 0 && err == nil && avail >= h.MinRecvBuffer() {
				t.Fatalf("stuck with %d bytes", avail)
			}
			if h.Err() != nil || n == 0 && avail == len(data) {
				break
			}
			if !h.Pending() {
				h.Request(MethodPlay)
			}
		}
	})
}
