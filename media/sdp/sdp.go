// package sdp parses session descriptions, RFC 8866: the text by which a peer tells what media it sends and how.
//
// It iterates over the caller's buffer and holds nothing. Returned slices are views of the argument, and remote
// data as far as this package knows: only their syntax is checked.
package sdp

import (
	"bytes"
	"io"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

const maxPayloadType = 127

// Validate checks description b: every line, that it starts with v=0 and its m= values.
// [NextLine], [NextMedia] and [ParseMedia] do not fail on a valid description.
func Validate(b []byte) error {
	typ, value, n, err := NextLine(b)
	if err != nil || typ != 'v' {
		return lneto.ErrInvalidField
	} else if len(value) != 1 || value[0] != '0' {
		return lneto.ErrUnsupported
	}
	for {
		b = b[n:]
		typ, value, n, err = NextLine(b)
		if err == io.EOF {
			return nil
		} else if err == nil && typ == 'm' {
			_, _, _, _, err = ParseMedia(value)
		}
		if err != nil {
			return err
		}
	}
}

// NextLine returns b's first line as its type, i.e. 'a', and value, and the bytes read to discard.
// Blank lines are skipped. io.EOF once no lines are left.
func NextLine(b []byte) (typ byte, value []byte, n int, err error) {
	for n < len(b) {
		line := b[n:]
		if eol := bytes.IndexByte(line, '\n'); eol >= 0 {
			line = line[:eol]
			n++
		}
		n += len(line)
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			continue
		} else if len(line) < 2 || line[1] != '=' || line[0] < 'a' || line[0] > 'z' ||
			bytes.IndexByte(line, '\r') >= 0 || bytes.IndexByte(line, 0) >= 0 {
			return 0, nil, 0, lneto.ErrInvalidField // RFC 8866 9: a value holds no NUL, CR nor LF.
		}
		return line[0], line[2:], n, nil
	}
	return 0, nil, n, io.EOF
}

// NextMedia returns b's first media section, its m= line up to the next one, and the bytes read to discard.
// Lines before it, the session's, are skipped. io.EOF once no sections are left.
func NextMedia(b []byte) (section []byte, n int, err error) {
	start := -1
	for {
		typ, _, nl, err := NextLine(b[n:])
		switch {
		case err == io.EOF && start >= 0:
			return b[start:], len(b), nil
		case err != nil:
			return nil, 0, err
		case typ == 'm' && start >= 0:
			return b[start:n], n, nil
		case typ == 'm':
			start = n
		}
		n += nl
	}
}

// ParseMedia parses an m= value, i.e. "video 0 RTP/AVP 96 97". formats is the argument to [NextFormat].
func ParseMedia(value []byte) (media []byte, port uint16, proto, formats []byte, err error) {
	media, rest := cutField(value)
	portField, rest := cutField(rest)
	proto, formats = cutField(rest)
	portField, _, _ = bytes.Cut(portField, []byte{'/'}) // Drop the port count.
	v, ok := internal.ParseDecimal(portField, 0xffff)
	if !ok || len(proto) == 0 || len(formats) == 0 {
		return nil, 0, nil, nil, lneto.ErrInvalidField
	}
	return media, uint16(v), proto, formats, nil
}

// NextFormat returns the first RTP payload type of a m= value's formats and the bytes read to discard. io.EOF once none are left.
func NextFormat(formats []byte) (payloadType uint8, n int, err error) {
	field, rest := cutField(formats)
	if len(field) == 0 {
		return 0, len(formats), io.EOF
	}
	v, ok := internal.ParseDecimal(field, maxPayloadType)
	if !ok {
		return 0, 0, lneto.ErrInvalidField
	}
	return uint8(v), len(formats) - len(rest), nil
}

// CutAttribute splits an a= value, i.e. "control:track1" into "control" and "track1". attr is nil for a key alone.
func CutAttribute(value []byte) (key, attr []byte) {
	key, attr, _ = bytes.Cut(value, []byte{':'})
	return key, attr
}

// ParseRTPMap parses an rtpmap attribute, i.e. "97 L16/44100/2". params is nil if absent.
func ParseRTPMap(attr []byte) (payloadType uint8, encoding []byte, clockRate uint32, params []byte, err error) {
	field, rest := cutField(attr)
	pt, okpt := internal.ParseDecimal(field, maxPayloadType)
	field, _ = cutField(rest)
	encoding, clock, _ := bytes.Cut(field, []byte{'/'})
	clock, params, _ = bytes.Cut(clock, []byte{'/'})
	clockRate, ok := internal.ParseDecimal(clock, 0xffff_ffff)
	if !okpt || !ok || clockRate == 0 || len(encoding) == 0 {
		return 0, nil, 0, nil, lneto.ErrInvalidField
	}
	return uint8(pt), encoding, clockRate, params, nil
}

// ParseFmtp parses a fmtp attribute, i.e. "96 packetization-mode=1". params is the argument to [NextParam].
func ParseFmtp(attr []byte) (payloadType uint8, params []byte, err error) {
	field, params := cutField(attr)
	pt, ok := internal.ParseDecimal(field, maxPayloadType)
	if !ok {
		return 0, nil, lneto.ErrInvalidField
	}
	return uint8(pt), params, nil
}

// NextParam returns the first of fmtp params and the bytes read to discard. value is nil for a key alone.
// io.EOF once none are left, its only error.
func NextParam(params []byte) (key, value []byte, n int, err error) {
	for n < len(params) {
		param := params[n:]
		if end := bytes.IndexByte(param, ';'); end >= 0 {
			param = param[:end]
			n++
		}
		n += len(param)
		param = trimSpace(param)
		if len(param) > 0 {
			key, value, _ = bytes.Cut(param, []byte{'='}) // Values hold '=' too, i.e. base64.
			return key, value, n, nil
		}
	}
	return nil, nil, n, io.EOF
}

// cutField returns b's first space separated field, empty if none, and what follows it: b's end, less leading spaces.
func cutField(b []byte) (field, rest []byte) {
	b = trimLeft(b)
	if i := bytes.IndexByte(b, ' '); i >= 0 {
		return b[:i], trimLeft(b[i:])
	}
	return b, nil
}

func trimSpace(b []byte) []byte {
	b = trimLeft(b)
	for len(b) > 0 && b[len(b)-1] == ' ' {
		b = b[:len(b)-1]
	}
	return b
}

func trimLeft(b []byte) []byte {
	for len(b) > 0 && b[0] == ' ' {
		b = b[1:]
	}
	return b
}
