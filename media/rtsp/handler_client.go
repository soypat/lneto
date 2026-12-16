package rtsp

import (
	"bytes"
	"errors"
	"math"
	"net"
	"time"
	"unsafe"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/media/sdp"
)

// Config configures a [HandlerClient]. It may be shared between them if Credential is safe for concurrent use.
type Config struct {
	// URL of the presentation, i.e. "rtsp://10.0.0.7/stream1". Required, without user information which is Credential's.
	URL string
	// UserAgent sent with requests. Optional.
	UserAgent string
	// Credential answers the server's challenge. Optional: without it requests challenged are refused.
	Credential Credential
	// MaxMessage is the most bytes a received message takes, fields and media description included, or an
	// interleaved packet, larger ones being skipped. Required [512..65535].
	MaxMessage int
}

// ClientResources is the memory of a single [HandlerClient].
type ClientResources struct {
	// Tracks are offered the server's media sections, each to the first one to accept it. Required [1..127].
	Tracks []Track
	// StateBuf keeps what the server has the client repeat: base URL, controls, session and challenge. Required [256..65535].
	StateBuf []byte
	// NumHeaderFields is the most fields a message may have. Required [8..1024].
	NumHeaderFields int
}

func (cfg *Config) validate(res *ClientResources) error {
	_, authority, _ := bytes.Cut(s2b(cfg.URL), []byte("://"))
	if end := bytes.IndexByte(authority, '/'); end >= 0 {
		authority = authority[:end]
	}
	if !isURL(cfg.URL) || len(authority) == 0 || bytes.IndexByte(authority, '@') >= 0 || hasControl(s2b(cfg.UserAgent)) ||
		cfg.MaxMessage < 512 || cfg.MaxMessage > math.MaxUint16 ||
		len(res.Tracks) == 0 || len(res.Tracks) > 127 ||
		len(res.StateBuf) < 256 || len(res.StateBuf) > math.MaxUint16 ||
		res.NumHeaderFields < 8 || res.NumHeaderFields > 1024 {
		return lneto.ErrInvalidConfig
	}
	for _, node := range res.Tracks {
		if node == nil {
			return lneto.ErrInvalidConfig
		}
	}
	return nil
}

type clientState uint8

const (
	stateUnconfigured clientState = iota
	stateReady                    // Configured. Needs Open.
	stateDescribing               // DESCRIBE is owed or unanswered.
	stateSettingUp                // SETUP of a track is owed or unanswered.
	stateActive                   // Accepted tracks are set up.
	stateClosing                  // TEARDOWN is owed.
	stateClosed
	stateFailed // With err.
)

var errNoTrack = errors.New("rtsp: no track accepted media")

// HandlerClient is the client side of a RTSP connection, with neither I/O, buffers for it nor clock, as [tcp.Handler] of TCP's.
// [HandlerClient.Recv] takes what is received and [HandlerClient.Send] writes what is to be sent.
// Use [Conn] to drive one over a [Transport]. Not safe for concurrent use.
type HandlerClient struct {
	cfg    Config
	hdr    httpraw.HeaderV1 // Of the message being received, which it views.
	tracks []clientTrack
	// buf holds what was stored, at its start, and the challenge, at its end. It is ClientResources.StateBuf.
	buf       []byte
	stored    uint16
	base      view // URL controls are relative to, cfg.URL if empty.
	control   view // Of all tracks at once.
	session   view // Stored last as it may change.
	challenge view // Answered by every request, if any.
	timeout   uint32

	err       error
	skip      int    // Bytes left to discard of a packet too large.
	cseq      uint32 // Of the last request.
	replyCSeq uint32
	reply     StatusCode // Owed to a request of the server.
	state     clientState
	owed      Method // Request to send.
	inflight  Method // Request to be answered. One of both at most.
	retried   bool   // Request already answered a challenge.
	played    bool   // Server accepted a PLAY.
}

// clientTrack is a [Track] and the media section it accepted.
type clientTrack struct {
	node     Track
	control  view
	spec     TransportSpec
	accepted bool
	ready    bool // Set up.
}

// view is a piece of HandlerClient.buf.
type view struct{ start, end uint16 }

// Configure sets the settings and memory of h. Needs [HandlerClient.Open] after to connect.
func (h *HandlerClient) Configure(cfg Config, res ClientResources) error {
	if h.state != stateUnconfigured && h.state != stateReady {
		return lneto.ErrBadState
	} else if err := cfg.validate(&res); err != nil {
		return err
	}
	h.cfg = cfg
	internal.SliceReuse(&h.tracks, len(res.Tracks))
	for _, node := range res.Tracks {
		h.tracks = append(h.tracks, clientTrack{node: node})
	}
	h.buf = res.StateBuf
	h.hdr.ConfigNoFirstLine(true)
	h.hdr.ConfigParseReadOnly(true)
	h.hdr.ConfigBufferGrowth(false)
	h.hdr.Reset(h.buf[:0], res.NumHeaderFields)
	h.state = stateReady
	h.Reset()
	return nil
}

// Reset readies h for a new connection, forgetting the last one. It leaves Tracks as they are: they need reopening.
func (h *HandlerClient) Reset() {
	if h.state == stateUnconfigured {
		return
	}
	clear(h.buf)
	for i := range h.tracks {
		h.tracks[i] = clientTrack{node: h.tracks[i].node}
	}
	h.hdr.Reset(h.buf[:0], 0)
	h.stored, h.base, h.control, h.session, h.challenge, h.timeout = 0, view{}, view{}, view{}, view{}, 0
	h.err, h.skip, h.cseq, h.reply = nil, 0, 0, 0
	h.owed, h.inflight, h.retried, h.played = 0, 0, false, false
	h.state = stateReady
}

// Open starts the connection and writes its first request to dst. What follows is written by [HandlerClient.Send]
// until accepted Tracks are set up, which is when [HandlerClient.Pending] is false.
func (h *HandlerClient) Open(dst []byte) (n int, err error) {
	if h.state != stateReady {
		return 0, lneto.ErrBadState
	}
	n, err = h.putRequest(dst, MethodDescribe)
	if err == nil {
		h.inflight = MethodDescribe
		h.state = stateDescribing
	}
	return n, err
}

// Recv handles the message or packet at b's start and returns the bytes read to discard, 0 if b does not hold it whole.
// Packets are handed to Tracks in place. Call [HandlerClient.Send] after. Errors:
//   - [StatusCode] if the server refused a request. h goes on if [HandlerClient.Err] is nil.
//   - [net.ErrClosed] once closed.
//   - Any other error ends h, as [HandlerClient.Err] tells from then on.
func (h *HandlerClient) Recv(b []byte) (n int, err error) {
	if h.state < stateDescribing {
		return 0, lneto.ErrBadState
	} else if err = h.Err(); err != nil || len(b) == 0 {
		return 0, err
	}
	switch {
	case h.skip > 0:
		n = min(h.skip, len(b))
		h.skip -= n
		return n, nil
	case b[0] == magicInterleaved:
		return h.recvInterleaved(b), nil
	case b[0] == '\r' || b[0] == '\n':
		for n < len(b) && (b[n] == '\r' || b[n] == '\n') {
			n++
		}
		return n, nil // Blank lines are let be between messages.
	}
	msg, n, err := h.parse(b[:min(len(b), h.cfg.MaxMessage)])
	if err == lneto.ErrTruncatedFrame {
		if len(b) < h.cfg.MaxMessage {
			return 0, nil
		}
		err = lneto.ErrBufferFull
	}
	if err != nil {
		return 0, h.fail(err)
	} else if msg.code == 0 {
		h.recvRequest(msg)
		return n, nil
	}
	return n, h.recvResponse(msg)
}

// recvInterleaved hands a packet to its track and returns the bytes read, 0 if b does not hold it whole.
func (h *HandlerClient) recvInterleaved(b []byte) int {
	channel, _, n, err := NextInterleaved(b)
	if n > h.cfg.MaxMessage {
		read := min(n, len(b))
		h.skip = n - read
		return read
	} else if err != nil {
		return 0
	}
	for i := range h.tracks {
		tr := &h.tracks[i]
		if !tr.ready || !tr.spec.Interleaved {
			continue
		}
		// What tracks make of packets is their own matter, not the connection's.
		switch channel {
		case tr.spec.Channel:
			tr.node.Demux(b[:n:n], SizeInterleaved)
		case tr.spec.ControlChannel:
			tr.node.Control().Demux(b[:n:n], SizeInterleaved)
		}
	}
	return n
}

// message is what a message says besides its fields, which are in HandlerClient.hdr.
type message struct {
	code    StatusCode // 0 for requests.
	method  Method     // Of requests.
	cseq    uint32
	hasCSeq bool
	fields  []byte // Lines of HandlerClient.hdr.
	body    []byte
}

// parse parses the message at b's start. [lneto.ErrTruncatedFrame] if b does not hold it whole.
func (h *HandlerClient) parse(b []byte) (msg message, n int, err error) {
	if bytes.HasPrefix(b, []byte(protocolName)) {
		msg.code, _, n, err = ParseStatusLine(b)
	} else {
		var method []byte
		method, _, n, err = ParseRequestLine(b)
		msg.method = MethodFromBytes(method)
	}
	if err != nil {
		return message{}, 0, err
	}
	h.hdr.Reset(b[n:], 0)
	needMore, err := h.hdr.TryParse(msg.code != 0)
	if needMore {
		return message{}, 0, lneto.ErrTruncatedFrame
	} else if err != nil {
		return message{}, 0, err
	}
	msg.fields = b[n : n+h.hdr.BufferParsed()]
	n += len(msg.fields)
	length, _, err := h.hdr.ContentLength()
	if err != nil {
		return message{}, 0, err
	} else if length < 0 || length > int64(h.cfg.MaxMessage-n) {
		return message{}, 0, lneto.ErrBufferFull
	} else if int(length) > len(b)-n {
		return message{}, 0, lneto.ErrTruncatedFrame
	}
	msg.body = b[n : n+int(length)]
	msg.cseq, msg.hasCSeq = internal.ParseDecimal(h.hdr.GetFold("CSeq"), math.MaxUint32)
	return msg, n + int(length), nil
}

// recvRequest owes a reply to a request of the server.
func (h *HandlerClient) recvRequest(msg message) {
	if !msg.hasCSeq {
		return // Can't be answered.
	}
	h.replyCSeq = msg.cseq
	h.reply = StatusNotImplemented
	if msg.method == MethodOptions || msg.method == MethodGetParameter && len(msg.body) == 0 {
		h.reply = StatusOK // Asks if the client is alive.
	}
}

func (h *HandlerClient) recvResponse(msg message) error {
	if msg.code < StatusOK || h.inflight == 0 || msg.hasCSeq && msg.cseq != h.cseq {
		return nil // Provisional or not to the request awaiting an answer.
	}
	method := h.inflight
	h.inflight = 0
	if msg.code == StatusUnauthorized && !h.retried {
		stored, err := h.storeChallenge(msg.fields)
		if err != nil {
			return h.fail(err)
		} else if stored {
			h.owed = method
			h.retried = true
			return nil
		}
	}
	if !msg.code.isSuccess() {
		if h.state != stateActive {
			return h.fail(msg.code)
		}
		return msg.code
	}
	var err error
	switch method {
	case MethodDescribe:
		err = h.recvDescription(msg.body)
	case MethodSetup:
		err = h.recvSetup()
	case MethodPlay:
		h.played = true
	}
	if err != nil {
		return h.fail(err)
	}
	return nil
}

// storeChallenge keeps the challenge the Credential ranks highest. stored is false if it can answer none.
func (h *HandlerClient) storeChallenge(fields []byte) (stored bool, err error) {
	if h.cfg.Credential == nil {
		return false, nil
	}
	var challenge []byte
	best := 0
	for { // HeaderV1 only gets the first of fields repeated, ForEach allocates on TinyGo.
		line, n, err := nextLine(fields)
		if n == 0 {
			break
		}
		fields = fields[n:]
		if err != nil {
			continue
		}
		key, value, _ := bytes.Cut(line, []byte{':'})
		value = trimSpace(value)
		if !internal.EqualFoldASCII(b2s(key), "WWW-Authenticate") || len(value) == 0 {
			continue
		}
		if rank := h.cfg.Credential.Rank(value); rank > best {
			best, challenge = rank, value
		}
	}
	if challenge == nil {
		return false, nil
	}
	start := len(h.buf) - len(challenge)
	if start < int(h.stored) {
		return false, lneto.ErrBufferFull
	}
	copy(h.buf[start:], challenge)
	h.challenge = view{start: uint16(start), end: uint16(len(h.buf))}
	return true, nil
}

// recvDescription offers the media described to tracks and owes the SETUP of those accepting.
func (h *HandlerClient) recvDescription(description []byte) (err error) {
	if err = sdp.Validate(description); err != nil {
		return err
	}
	base := h.hdr.GetFold("Content-Base")
	if !isURL(b2s(base)) {
		base = h.hdr.GetFold("Content-Location")
	}
	if isURL(b2s(base)) {
		if h.base, err = h.store(base); err != nil {
			return err
		}
	}
	section, n, err := sdp.NextMedia(description)
	if err != nil {
		return errNoTrack
	}
	if h.control, err = h.storeControl(description[:n-len(section)]); err != nil {
		return err
	}
	refusal := errNoTrack
	for ; err == nil; section, n, err = sdp.NextMedia(description) {
		description = description[n:]
		for i := range h.tracks {
			tr := &h.tracks[i]
			if tr.accepted {
				continue
			}
			tr.accepted, err = tr.node.Offer(section)
			if tr.accepted {
				if tr.control, err = h.storeControl(section); err != nil {
					return err
				}
				tr.spec = requestSpec(tr.node, i)
				break
			} else if err != nil {
				refusal = err
			}
		}
	}
	h.state = stateSettingUp
	if h.nextTrack() == nil {
		return refusal
	}
	h.owe(MethodSetup)
	return nil
}

// requestSpec returns how the index'th track asks to travel.
func requestSpec(node Track, index int) (ts TransportSpec) {
	port := node.LocalPort()
	if port == 0 {
		channel := uint8(2 * index)
		return TransportSpec{Interleaved: true, Channel: channel, ControlChannel: channel + 1}
	}
	return TransportSpec{ClientPort: port, ClientControlPort: node.Control().LocalPort()}
}

// nextTrack returns the track to set up next, nil if all are.
func (h *HandlerClient) nextTrack() *clientTrack {
	for i := range h.tracks {
		if h.tracks[i].accepted && !h.tracks[i].ready {
			return &h.tracks[i]
		}
	}
	return nil
}

// recvSetup handles the answer to the SETUP of nextTrack and goes on to the next one.
func (h *HandlerClient) recvSetup() error {
	id, timeout, err := ParseSession(h.hdr.GetFold("Session"))
	if err != nil {
		return err
	}
	if b2s(id) != b2s(h.view(h.session)) {
		if h.session != (view{}) {
			h.stored = h.session.start
		}
		if h.session, err = h.store(id); err != nil {
			return err
		}
	}
	h.timeout = timeout
	value := h.hdr.GetFold("Transport")
	if len(value) == 0 {
		return lneto.ErrInvalidField
	}
	spec, err := ParseTransport(value)
	if err != nil {
		return err
	}
	tr := h.nextTrack()
	if spec.Interleaved != tr.spec.Interleaved {
		return lneto.ErrMismatch
	} else if spec.Channel != spec.ControlChannel {
		tr.spec.Channel, tr.spec.ControlChannel = spec.Channel, spec.ControlChannel // Server may pick others.
		if h.isChannelTaken(spec.Channel) || h.isChannelTaken(spec.ControlChannel) {
			return lneto.ErrMismatch
		}
	} else if spec.ClientPort != 0 && (spec.ClientPort != tr.spec.ClientPort || spec.ClientControlPort != tr.spec.ClientControlPort) {
		return lneto.ErrMismatch
	}
	tr.spec.ServerPort, tr.spec.ServerControlPort = spec.ServerPort, spec.ServerControlPort
	tr.ready = true
	if h.nextTrack() != nil {
		h.owe(MethodSetup)
	} else {
		h.state = stateActive
	}
	return nil
}

func (h *HandlerClient) isChannelTaken(channel uint8) bool {
	for i := range h.tracks {
		tr := &h.tracks[i]
		if tr.ready && tr.spec.Interleaved && (channel == tr.spec.Channel || channel == tr.spec.ControlChannel) {
			return true
		}
	}
	return false
}

// Send writes a message or packet owed to the server to dst and returns its length. Call until it returns 0.
func (h *HandlerClient) Send(dst []byte) (n int, err error) {
	switch h.state {
	case stateUnconfigured, stateReady:
		return 0, lneto.ErrBadState
	case stateClosing:
		n, err = h.putRequest(dst, MethodTeardown)
		if err != lneto.ErrShortBuffer {
			h.state = stateClosed
		}
		return n, err
	case stateClosed, stateFailed:
		return 0, h.Err()
	}
	if h.reply != 0 {
		n, err = h.putReply(dst)
		if err == nil {
			h.reply = 0
		}
		return n, err
	} else if h.owed != 0 {
		n, err = h.putRequest(dst, h.owed)
		if err == nil {
			h.inflight, h.owed = h.owed, 0
		} else if err != lneto.ErrShortBuffer {
			h.fail(err) // Credential's.
		}
		return n, err
	}
	return h.putInterleaved(dst)
}

// putInterleaved writes a packet owed by a track to dst.
func (h *HandlerClient) putInterleaved(dst []byte) (n int, err error) {
	if len(dst) < SizeInterleaved {
		return 0, lneto.ErrShortBuffer
	}
	dst = dst[:min(len(dst), SizeInterleaved+math.MaxUint16)]
	for i := range h.tracks {
		tr := &h.tracks[i]
		if !tr.ready || !tr.spec.Interleaved {
			continue
		}
		channel := tr.spec.ControlChannel
		n, err = tr.node.Control().Encapsulate(dst, -1, SizeInterleaved)
		if n == 0 || err != nil {
			channel = tr.spec.Channel
			n, err = tr.node.Encapsulate(dst, -1, SizeInterleaved)
		}
		if n > 0 && err == nil {
			PutInterleaved(dst, channel, uint16(n))
			return SizeInterleaved + n, nil
		}
	}
	return 0, nil
}

func (h *HandlerClient) putReply(dst []byte) (n int, err error) {
	w := writer{dst: dst}
	w.str(protocol + " ")
	w.uint(uint32(h.reply))
	w.str(" ")
	w.str(h.reply.String())
	w.str("\r\nCSeq: ")
	w.uint(h.replyCSeq)
	w.str("\r\n\r\n")
	return w.finish()
}

// putRequest writes a request to dst. h is unchanged on error.
func (h *HandlerClient) putRequest(dst []byte, m Method) (n int, err error) {
	w := writer{dst: dst}
	w.str(m.String())
	w.str(" ")
	start := w.n
	h.putURI(&w, m)
	uri := dst[start:w.n]
	w.str(" " + protocol + "\r\nCSeq: ")
	w.uint(h.cseq + 1)
	if h.cfg.UserAgent != "" {
		w.str("\r\nUser-Agent: ")
		w.str(h.cfg.UserAgent)
	}
	if h.session != (view{}) {
		w.str("\r\nSession: ")
		w.bytes(h.view(h.session))
	}
	switch m {
	case MethodDescribe:
		w.str("\r\nAccept: application/sdp")
	case MethodSetup:
		spec := &h.nextTrack().spec
		w.str("\r\nTransport: ")
		w.transport(spec)
		if spec.Interleaved { // Servers which heed it send packets which are not skipped.
			const sizeHeaderRTP = 12
			w.str("\r\nBlocksize: ")
			w.uint(uint32(h.cfg.MaxMessage - SizeInterleaved - sizeHeaderRTP))
		}
	case MethodPlay:
		if !h.played { // Optional, but some servers refuse to start without. Later it would rewind media that was paused.
			w.str("\r\nRange: npt=0.000-")
		}
	}
	if h.challenge != (view{}) {
		w.str("\r\nAuthorization: ")
		if w.err == nil {
			n, err = h.cfg.Credential.Authorize(dst[w.n:], h.view(h.challenge), m.String(), uri)
			if err != nil {
				w.fail(err)
			} else {
				w.n += n
			}
		}
	}
	w.str("\r\n\r\n")
	n, err = w.finish()
	if err == nil {
		h.cseq++
	}
	return n, err
}

// putURI writes what the request is on: a track for SETUP, all of them otherwise.
// Relative controls are appended to the base as clients do, and servers expect, instead of resolved as RFC 2326 C.1.1 has it.
func (h *HandlerClient) putURI(w *writer, m Method) {
	control := h.view(h.control)
	if m == MethodSetup {
		control = h.view(h.nextTrack().control)
	}
	if isURL(b2s(control)) {
		w.bytes(control)
		return
	}
	base := h.cfg.URL
	if h.base != (view{}) {
		base = b2s(h.view(h.base))
	}
	w.str(base)
	if len(control) > 0 {
		if base[len(base)-1] != '/' && control[0] != '/' {
			w.str("/")
		}
		w.bytes(control)
	}
}

// Request has Send write a request for m: PLAY, PAUSE, or OPTIONS and GET_PARAMETER which keep the session alive.
// The answer is received with [HandlerClient.Recv]. [lneto.ErrExhausted] if one is pending already, [lneto.ErrBadState] if
// Tracks are not set up. The first PLAY starts media from its beginning, later ones resume it.
func (h *HandlerClient) Request(m Method) error {
	switch m {
	case MethodPlay, MethodPause, MethodOptions, MethodGetParameter:
	default:
		return lneto.ErrUnsupported
	}
	if h.state != stateActive {
		return lneto.ErrBadState
	} else if h.Pending() {
		return lneto.ErrExhausted
	}
	h.owe(m)
	return nil
}

func (h *HandlerClient) owe(m Method) {
	h.owed = m
	h.retried = false
}

// Close ends h. If the server holds a session Send then writes its TEARDOWN, which is not awaited.
func (h *HandlerClient) Close() error {
	switch h.state {
	case stateUnconfigured, stateReady:
		return lneto.ErrBadState
	case stateClosing, stateClosed:
		return net.ErrClosed
	}
	h.owed, h.inflight, h.reply = 0, 0, 0
	h.state = stateClosed
	if h.session != (view{}) {
		h.state = stateClosing
	}
	return nil
}

// fail ends h with err, which it returns.
func (h *HandlerClient) fail(err error) error {
	h.owed, h.inflight, h.reply = 0, 0, 0
	h.state = stateFailed
	h.err = err
	return err
}

// Pending returns true if a request is to be sent or answered.
func (h *HandlerClient) Pending() bool {
	return h.owed != 0 || h.inflight != 0 || h.state == stateClosing
}

// Err returns the error which ended h, [net.ErrClosed] if closed. nil if it goes on.
func (h *HandlerClient) Err() error {
	switch h.state {
	case stateClosing, stateClosed:
		return net.ErrClosed
	case stateFailed:
		return h.err
	}
	return nil
}

// RemotePorts returns the server's UDP ports for a track, 0 if it did not tell them. ok is false if it isn't set up over UDP.
func (h *HandlerClient) RemotePorts(track int) (media, control uint16, ok bool) {
	if track < 0 || track >= len(h.tracks) || !h.tracks[track].ready || h.tracks[track].spec.Interleaved {
		return 0, 0, false
	}
	spec := &h.tracks[track].spec
	return spec.ServerPort, spec.ServerControlPort, true
}

// SessionTimeout is how long the session lasts without requests from the client. 0 before it starts.
func (h *HandlerClient) SessionTimeout() time.Duration { return time.Duration(h.timeout) * time.Second }

// MinRecvBuffer is the length of b Recv needs to take any message.
func (h *HandlerClient) MinRecvBuffer() int { return h.cfg.MaxMessage }

// MinSendBuffer is the length of dst Open and Send need to write any message.
func (h *HandlerClient) MinSendBuffer() int {
	if h.state == stateUnconfigured {
		return 0
	}
	const fixed = 256 // Method, field names, numbers and Transport.
	// The URI is in the request twice, if Authorization repeats it.
	n := fixed + 2*len(h.cfg.URL) + len(h.cfg.UserAgent) + 2*len(h.buf)
	if h.cfg.Credential != nil {
		n += h.cfg.Credential.Overhead()
	}
	return n
}

func (h *HandlerClient) view(v view) []byte { return h.buf[v.start:v.end] }

// store keeps b, which is not part of buf.
func (h *HandlerClient) store(b []byte) (v view, err error) {
	limit := len(h.buf)
	if h.challenge != (view{}) {
		limit = int(h.challenge.start)
	}
	if len(b) > limit-int(h.stored) {
		return view{}, lneto.ErrBufferFull
	}
	v.start = h.stored
	h.stored += uint16(copy(h.buf[v.start:limit], b))
	v.end = h.stored
	return v, nil
}

// storeControl keeps the control attribute of valid SDP lines. Empty if it is absent or "*", both of which mean the base URL.
func (h *HandlerClient) storeControl(lines []byte) (view, error) {
	for {
		typ, value, n, err := sdp.NextLine(lines)
		if err != nil {
			return view{}, nil
		}
		lines = lines[n:]
		key, control := sdp.CutAttribute(value)
		if typ != 'a' || b2s(key) != "control" {
			continue
		}
		control = trimSpace(control)
		if len(control) == 0 || b2s(control) == "*" {
			return view{}, nil
		} else if !isToken(control) {
			return view{}, lneto.ErrInvalidField // Would write more than a URI in requests.
		}
		return h.store(control)
	}
}

// isURL returns true if s is an absolute URL that can be part of a request.
func isURL(s string) bool {
	const scheme, secure = "rtsp://", "rtsps://"
	return (len(s) >= len(scheme) && internal.EqualFoldASCII(s[:len(scheme)], scheme) ||
		len(s) >= len(secure) && internal.EqualFoldASCII(s[:len(secure)], secure)) && isToken(s2b(s))
}

// s2b converts a string to a byte slice without memory allocation. Must not be written to.
func s2b(s string) []byte { return unsafe.Slice(unsafe.StringData(s), len(s)) }
