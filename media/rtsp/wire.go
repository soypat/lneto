package rtsp

import (
	"bytes"
	"encoding/binary"
	"math"
	"strconv"
	"unsafe"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

const (
	// SizeInterleaved is the size of the header of an interleaved packet. RFC 2326 10.12.
	SizeInterleaved = 4
	// DefaultSessionTimeout is the timeout in seconds of sessions which do not tell theirs.
	DefaultSessionTimeout = 60

	magicInterleaved = '$'
	protocol         = "RTSP/1.0"
	protocolName     = "RTSP/"
)

// NextInterleaved returns the interleaved packet at b's start, which is its '$', and the bytes read to discard.
// Returns [lneto.ErrTruncatedFrame] if b does not hold it whole, n being the length needed to get further.
func NextInterleaved(b []byte) (channel uint8, packet []byte, n int, err error) {
	if len(b) > 0 && b[0] != magicInterleaved {
		return 0, nil, 0, lneto.ErrInvalidField
	} else if len(b) < SizeInterleaved {
		return 0, nil, SizeInterleaved, lneto.ErrTruncatedFrame
	}
	n = SizeInterleaved + int(binary.BigEndian.Uint16(b[2:]))
	if len(b) < n {
		return 0, nil, n, lneto.ErrTruncatedFrame
	}
	return b[1], b[SizeInterleaved:n:n], n, nil
}

// PutInterleaved writes to dst[:SizeInterleaved] the header of a packet of the given length.
func PutInterleaved(dst []byte, channel uint8, length uint16) {
	_ = dst[SizeInterleaved-1]
	dst[0] = magicInterleaved
	dst[1] = channel
	binary.BigEndian.PutUint16(dst[2:], length)
}

// ParseStatusLine parses the first line of a response and returns the bytes read, which fields follow.
// Returns [lneto.ErrTruncatedFrame] if b holds no whole line.
func ParseStatusLine(b []byte) (code StatusCode, reason []byte, n int, err error) {
	line, n, err := nextLine(b)
	if err != nil {
		return 0, nil, 0, err
	}
	version, rest, _ := bytes.Cut(line, []byte{' '})
	if err = checkProtocol(version); err != nil {
		return 0, nil, 0, err
	}
	digits, reason, _ := bytes.Cut(rest, []byte{' '})
	v, ok := internal.ParseDecimal(digits, 999)
	if !ok || v < 100 || len(digits) != 3 {
		return 0, nil, 0, lneto.ErrInvalidField
	}
	return StatusCode(v), reason, n, nil
}

// ParseRequestLine parses the first line of a request and returns the bytes read, which fields follow.
// Returns [lneto.ErrTruncatedFrame] if b holds no whole line.
func ParseRequestLine(b []byte) (method, uri []byte, n int, err error) {
	line, n, err := nextLine(b)
	if err != nil {
		return nil, nil, 0, err
	}
	method, rest, _ := bytes.Cut(line, []byte{' '})
	uri, version, _ := bytes.Cut(rest, []byte{' '})
	if len(method) == 0 || len(uri) == 0 {
		return nil, nil, 0, lneto.ErrInvalidField
	} else if err = checkProtocol(version); err != nil {
		return nil, nil, 0, err
	}
	return method, uri, n, nil
}

// nextLine returns the first line of b without its end and the bytes read. A lone LF ends lines too.
// Returns [lneto.ErrInvalidField] for a line read which has control characters.
func nextLine(b []byte) (line []byte, n int, err error) {
	eol := bytes.IndexByte(b, '\n')
	if eol < 0 {
		return nil, 0, lneto.ErrTruncatedFrame
	}
	line = b[:eol]
	if eol > 0 && line[eol-1] == '\r' {
		line = line[:eol-1]
	}
	if hasControl(line) {
		return nil, eol + 1, lneto.ErrInvalidField
	}
	return line, eol + 1, nil
}

func checkProtocol(version []byte) error {
	if b2s(version) == protocol {
		return nil
	} else if bytes.HasPrefix(version, []byte(protocolName)) {
		return lneto.ErrUnsupported
	}
	return lneto.ErrInvalidField
}

// ParseSession parses a Session value. The session lasts timeoutSeconds without requests, [DefaultSessionTimeout] if not told.
func ParseSession(value []byte) (id []byte, timeoutSeconds uint32, err error) {
	id, rest, _ := bytes.Cut(value, []byte{';'})
	id = trimSpace(id)
	if !isToken(id) {
		return nil, 0, lneto.ErrInvalidField
	}
	timeoutSeconds = DefaultSessionTimeout
	for len(rest) > 0 {
		var key, param []byte
		key, param, rest = cutParam(rest)
		if internal.EqualFoldASCII(b2s(key), "timeout") {
			if v, ok := internal.ParseDecimal(param, math.MaxUint32); ok && v > 0 {
				timeoutSeconds = v
			}
		}
	}
	return id, timeoutSeconds, nil
}

// TransportSpec is how a track's packets travel as agreed with SETUP. RFC 2326 12.39.
// Either within the RTSP connection, interleaved, or over unicast UDP.
type TransportSpec struct {
	Interleaved bool
	// Channels of interleaved packets.
	Channel, ControlChannel uint8
	// UDP ports. The server's are 0 in a request, or if unknown.
	ClientPort, ClientControlPort uint16
	ServerPort, ServerControlPort uint16
}

// ParseTransport parses a Transport value, of which only the first transport is read if a list.
// Channels and ports missing are 0. A lone port or channel is followed by its control one.
// Returns [lneto.ErrUnsupported] for transports TransportSpec can't hold, i.e. multicast.
func ParseTransport(value []byte) (ts TransportSpec, err error) {
	value, _, _ = bytes.Cut(value, []byte{','})
	proto, rest, _ := bytes.Cut(value, []byte{';'})
	name := b2s(trimSpace(proto))
	switch {
	case internal.EqualFoldASCII(name, "RTP/AVP/TCP"):
		ts.Interleaved = true
	case internal.EqualFoldASCII(name, "RTP/AVP"), internal.EqualFoldASCII(name, "RTP/AVP/UDP"):
	default:
		return TransportSpec{}, lneto.ErrUnsupported
	}
	for len(rest) > 0 {
		var key, param []byte
		key, param, rest = cutParam(rest)
		var first, control uint16
		ok := true
		switch name := b2s(key); {
		case internal.EqualFoldASCII(name, "multicast"):
			return TransportSpec{}, lneto.ErrUnsupported
		case internal.EqualFoldASCII(name, "interleaved") && ts.Interleaved:
			first, control, ok = parsePair(param, math.MaxUint8)
			ts.Channel, ts.ControlChannel = uint8(first), uint8(control)
		case internal.EqualFoldASCII(name, "client_port") && !ts.Interleaved:
			ts.ClientPort, ts.ClientControlPort, ok = parsePair(param, math.MaxUint16)
		case internal.EqualFoldASCII(name, "server_port") && !ts.Interleaved:
			ts.ServerPort, ts.ServerControlPort, ok = parsePair(param, math.MaxUint16)
		}
		if !ok {
			return TransportSpec{}, lneto.ErrInvalidField
		}
	}
	return ts, nil
}

// parsePair parses a range such as "0-1". The second number follows the first if missing.
func parsePair(b []byte, limit uint32) (first, second uint16, ok bool) {
	b0, b1, isPair := bytes.Cut(b, []byte{'-'})
	v0, ok := internal.ParseDecimal(b0, limit)
	v1 := v0 + 1
	if ok && isPair {
		v1, ok = internal.ParseDecimal(b1, limit)
	}
	return uint16(v0), uint16(v1), ok && v1 <= limit && v0 != v1
}

// Put writes the Transport value to dst and returns its length.
func (ts *TransportSpec) Put(dst []byte) (n int, err error) {
	w := writer{dst: dst}
	w.transport(ts)
	return w.finish()
}

// cutParam splits the first of parameters separated by ';' into what precedes and follows its '='.
func cutParam(params []byte) (key, value, rest []byte) {
	param, rest, _ := bytes.Cut(params, []byte{';'})
	key, value, _ = bytes.Cut(param, []byte{'='})
	return trimSpace(key), trimSpace(value), rest
}

// writer writes text to dst while it fits.
type writer struct {
	dst []byte
	n   int
	err error // First one.
}

func (w *writer) str(s string) {
	if len(s) > len(w.dst)-w.n {
		w.fail(lneto.ErrShortBuffer)
	} else if w.err == nil {
		w.n += copy(w.dst[w.n:], s)
	}
}

func (w *writer) bytes(b []byte) { w.str(b2s(b)) }

func (w *writer) uint(v uint32) {
	var buf [10]byte
	w.bytes(strconv.AppendUint(buf[:0], uint64(v), 10))
}

func (w *writer) pair(name string, first, second uint16) {
	w.str(name)
	w.uint(uint32(first))
	w.str("-")
	w.uint(uint32(second))
}

func (w *writer) transport(ts *TransportSpec) {
	if ts.Interleaved {
		w.str("RTP/AVP/TCP;unicast")
		w.pair(";interleaved=", uint16(ts.Channel), uint16(ts.ControlChannel))
		return
	}
	w.str("RTP/AVP;unicast")
	w.pair(";client_port=", ts.ClientPort, ts.ClientControlPort)
	if ts.ServerPort != 0 {
		w.pair(";server_port=", ts.ServerPort, ts.ServerControlPort)
	}
}

func (w *writer) fail(err error) {
	if w.err == nil {
		w.err = err
	}
}

// finish returns the length written, 0 if it failed.
func (w *writer) finish() (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	return w.n, nil
}

// hasControl returns true if b has ASCII control characters, which could start a line of their own if echoed.
func hasControl(b []byte) bool {
	for _, c := range b {
		if c < ' ' || c == 0x7f {
			return true
		}
	}
	return false
}

// isToken returns true if b can be echoed as a part of a line: it is not empty nor has spaces.
func isToken(b []byte) bool {
	return len(b) > 0 && !hasControl(b) && bytes.IndexByte(b, ' ') < 0
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// b2s converts byte slice to a string without memory allocation.
func b2s(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }
