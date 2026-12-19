package httpraw

import (
	"bytes"
	"io"
)

// Multipart splits a "multipart/form-data" body into its parts. Such bodies
// frame their fields with a delimiter instead of escaping them, so a part's
// value has no length: it ends where the next delimiter begins.
//
// Multipart stores none of the body, leaving the caller to decide what to keep,
// what to skip and when a part has grown too large. Both methods report how much
// of buf they consumed, which the caller compacts away before reading more in:
//
//	var m httpraw.Multipart
//	m.SetContentType(contentType)
//	var hdr httpraw.MultipartHeader
//	for {
//		parsed, err := m.NextHeader(&hdr, buf[:buflen])
//		if err == httpraw.ErrNeedMoreData {
//			continue // Header block incomplete: read more into buf[buflen:] and retry.
//		} else if err != nil {
//			break // io.EOF at the closing delimiter, body done.
//		}
//		buflen = copy(buf, buf[parsed:buflen])
//		for {
//			bodyLen, restOff, done := m.NextBody(buf[:buflen])
//			// Consume buf[:bodyLen] for hdr.Name, then compact and read more.
//			buflen = copy(buf, buf[restOff:buflen])
//			if done {
//				break
//			}
//		}
//	}
type Multipart struct {
	// Boundary is the delimiter parameter of the body's Content-Type field,
	// without the leading "--" the delimiter carries on the wire.
	Boundary []byte
	// bodyStart is set while the next NextBody data begins the part's content.
	bodyStart bool
}

// MultipartHeader is a part's header block and the Content-Disposition
// parameters that identify it.
type MultipartHeader struct {
	// PartView is the part's raw header block, ending in its final CRLF and
	// empty for a part with no fields. It aliases the buffer it was parsed
	// from, so it is only valid until that buffer is compacted or read into again.
	PartView []byte
	// Name is the name parameter of a part's Content-Disposition field,
	// i.e: "photo" for `form-data; name="photo"; filename="beach.png"`.
	// Copied out of the buffer, so it outlives it, and reused between parts.
	Name []byte
	// Filename is the filename parameter of a part's Content-Disposition
	// field, empty when the part is not a file upload. Copied like Name.
	Filename []byte
}

// Reset clears the header for the next part, keeping the buffers Name and
// Filename were copied into so a reused header stops allocating.
func (hdr *MultipartHeader) Reset() {
	hdr.PartView = nil
	hdr.Name = hdr.Name[:0]
	hdr.Filename = hdr.Filename[:0]
}

// SetContentType sets [Multipart.Boundary] from the boundary parameter of a
// Content-Type field value, i.e: "abc123" for
// "multipart/form-data; boundary=abc123". The leading "--" the delimiter carries
// on the wire is not included. Fails when the parameter is absent or is not
// 1 to 70 bchars not ending in SP, RFC 2046 5.1.1; a zero length boundary would
// match every "--" in the body.
func (m *Multipart) SetContentType(contentType []byte) error {
	bound, err := contentParam(contentType, "boundary")
	if err != nil {
		return err
	} else if len(bound) == 0 || len(bound) > 70 || bound[len(bound)-1] == ' ' || notBchar.IndexAny(b2s(bound)) >= 0 {
		// RFC 2046 5.1.1: 1..70 bchars, required. Other bytes let parsers disagree on the delimiter.
		return errNoBoundary
	}
	m.Boundary = bound
	return nil
}

// NextHeader parses the leading part's header block off a multipart body into
// dst, returning how many bytes of data it consumed: the part's content begins
// at data[parsedLen]. [ErrNeedMoreData] error means data holds no complete
// delimiter and header block yet, so the caller reads more in and retries.
// Returns [io.EOF] once the closing delimiter is reached. dst is reset on error.
func (m *Multipart) NextHeader(dst *MultipartHeader, data []byte) (parsedLen int, err error) {
	dst.Reset()
	if len(m.Boundary) == 0 {
		return 0, errNoBoundary
	}
	idx := m.indexDelimiter(data)
	if idx < 0 {
		return 0, ErrNeedMoreData
	}
	after := idx + len("--") + len(m.Boundary)
	if after+2 > len(data) {
		return 0, ErrNeedMoreData // Cannot tell a closing delimiter yet.
	} else if data[after] == '-' && data[after+1] == '-' {
		return 0, io.EOF
	}
	// Delimiter is followed by CRLF, then the part's header block.
	if data[after] == '\r' {
		after++
	}
	if after >= len(data) {
		return 0, ErrNeedMoreData
	} else if data[after] != '\n' {
		return 0, errBadDelimiter
	}
	after++
	// Header block ends at its first empty line, which may be the first: a part with no fields,
	// RFC 2046 5.1.1. Lines end in CRLF or LF, as partField reads them.
	end := after // Preceded by the delimiter line's LF.
	for ; end < len(data); end++ {
		if data[end] == '\n' && (data[end-1] == '\n' || data[end-1] == '\r' && data[end-2] == '\n') {
			break
		}
	}
	if end == len(data) {
		return 0, ErrNeedMoreData
	}
	dst.PartView = data[after:end]
	if data[end-1] == '\r' {
		dst.PartView = data[after : end-1]
	}
	disposition := partField(dst.PartView)
	rest := disposition
	seenName := false
	seenFilename := false
	for len(rest) > 0 {
		var key, value []byte
		key, value, rest, err = NextContentParam(rest)
		if err != nil {
			dst.Reset()
			return 0, err
		} else if equalFold(key, "name") {
			if seenName {
				dst.Reset()
				return 0, errDuplicateKey
			}
			seenName = true
			dst.Name = append(dst.Name, value...)
		} else if equalFold(key, "filename") {
			if seenFilename {
				dst.Reset()
				return 0, errDuplicateKey
			}
			seenFilename = true
			dst.Filename = append(dst.Filename, value...)
		}
	}
	if !MediaTypeIs(disposition, "form-data") {
		dst.Name, dst.Filename = dst.Name[:0], dst.Filename[:0] // Only form-data names a field, RFC 7578 4.2.
	}
	m.bodyStart = true
	return end + 1, nil
}

// NextBody reports how much of data is part content, data[:bodyLen], and where
// what is left begins, data[restOff:], which the caller compacts to the front of
// its buffer before reading more in. done reports the part ended, in which case
// data[restOff:] begins the next part's delimiter; otherwise the bytes past
// bodyLen are a tail held back because it could still turn into a delimiter.
func (m *Multipart) NextBody(data []byte) (bodyLen, restOff int, done bool) {
	if m.bodyStart && len(data) >= len("--")+len(m.Boundary) {
		m.bodyStart = false
		if data[0] == '-' && data[1] == '-' && b2s(data[2:2+len(m.Boundary)]) == b2s(m.Boundary) {
			return 0, 0, true // Body omitted: the blank line's CRLF is the delimiter's, RFC 2046 5.1.1.
		}
	}
	idx := m.indexPartEnd(data)
	if idx >= 0 {
		return idx, idx + len("\r\n"), true
	}
	// Longest prefix of "\r\n--"+boundary that could still be completed.
	hold := min(len("\r\n--")+len(m.Boundary)-1, len(data))
	return len(data) - hold, len(data) - hold, false
}

// indexDelimiter returns the offset of the leading "--"+Boundary in data.
func (m *Multipart) indexDelimiter(data []byte) int {
	for i := 0; i+len("--")+len(m.Boundary) <= len(data); i++ {
		dash := bytes.IndexByte(data[i:], '-')
		if dash < 0 {
			return -1
		}
		i += dash
		if i+len("--")+len(m.Boundary) > len(data) {
			return -1
		}
		lineStart := i == 0 || data[i-1] == '\n' // Delimiter begins a line, RFC 2046 5.1.1.
		if lineStart && data[i+1] == '-' && b2s(data[i+2:i+2+len(m.Boundary)]) == b2s(m.Boundary) {
			return i
		}
	}
	return -1
}

// indexPartEnd returns the offset of the CRLF that closes a part, that is the
// CRLF preceding the next delimiter.
func (m *Multipart) indexPartEnd(data []byte) int {
	for i := 0; i+len("\r\n--")+len(m.Boundary) <= len(data); i++ {
		cr := bytes.IndexByte(data[i:], '\r')
		if cr < 0 {
			return -1
		}
		i += cr
		if i+len("\r\n--")+len(m.Boundary) > len(data) {
			return -1
		}
		if data[i+1] == '\n' && data[i+2] == '-' && data[i+3] == '-' &&
			b2s(data[i+4:i+4+len(m.Boundary)]) == b2s(m.Boundary) {
			return i
		}
	}
	return -1
}

// MediaTypeIs reports whether a Content-Type field value carries the given
// media type, ignoring case and any parameters that follow it, i.e: true for
// "text/plain; charset=utf-8" and media type "text/plain". mediaType must be
// ASCII lowercase. RFC 9110 8.3.1.
func MediaTypeIs(value []byte, mediaType string) bool {
	if semi := bytes.IndexByte(value, ';'); semi >= 0 {
		value = value[:semi]
	}
	return equalFold(trimOWS(value), mediaType)
}

// NextContentParam splits the leading parameter off a header field value or the rest of a previous call,
// i.e: "charset" and "utf-8" off "text/plain; charset=utf-8". Loop until key is nil:
//
//	key, val, rest, err := httpraw.NextContentParam(contentType)
//	for ; key != nil; key, val, rest, err = httpraw.NextContentParam(rest) {
//		// use key, val.
//	}
//
// Quoted values come without quotes and with escapes as on the wire. A parameter that is not
// token "=" ( token / quoted-string ), RFC 9110 5.6.6, returns nil key and an error, failing closed
// like mime.ParseMediaType.
func NextContentParam(value []byte) (key, paramValue, rest []byte, err error) {
	semi := bytes.IndexByte(value, ';')
	if semi < 0 {
		return nil, nil, nil, nil // No parameters left.
	}
	value = trimOWS(value[semi+1:])
	if len(value) == 0 {
		return nil, nil, nil, nil // Trailing semicolon.
	}
	eq := bytes.IndexByte(value, '=')
	if eq <= 0 || bytes.IndexByte(value[:eq], ';') >= 0 {
		return nil, nil, nil, errBadParam // Empty parameter key or no value found.
	}
	key = trimOWS(value[:eq])
	if notToken.IndexAny(b2s(key)) >= 0 {
		return nil, nil, nil, errBadParam // parameter-name is a token, RFC 9110 5.6.6.
	}
	paramValue = value[eq+1:]
	if len(paramValue) > 0 && paramValue[0] == '"' {
		end := 1 // Closing quote index, skipping quoted-pairs, RFC 9110 5.6.4.
		for end < len(paramValue) && paramValue[end] != '"' {
			if paramValue[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(paramValue) {
			return nil, nil, nil, errBadParam // Unterminated quoted string.
		} else if after := trimOWS(paramValue[end+1:]); len(after) > 0 && after[0] != ';' {
			return nil, nil, nil, errBadParam // Junk after quoted-string.
		}
		return key, paramValue[1:end], paramValue[end+1:], nil
	}
	end := bytes.IndexByte(paramValue, ';')
	if end >= 0 {
		paramValue, rest = paramValue[:end], paramValue[end:]
	}
	paramValue = trimOWS(paramValue)
	if len(paramValue) == 0 || notToken.IndexAny(b2s(paramValue)) >= 0 {
		return nil, nil, nil, errBadParam // parameter-value is token or quoted-string, RFC 9110 5.6.6.
	}
	return key, paramValue, rest, nil
}

// contentParam returns the value of a parameter of a header field value, i.e:
// "utf-8" for key "charset" of "text/plain; charset=utf-8". Quoted values are
// returned without their quotes and with escapes left as they appear on the
// wire. Key matching is case insensitive, RFC 9110 5.6.6.
// firstParam is nil if not found. Duplicate keys return [errDuplicateKey] and first encountered param matching key.
func contentParam(value []byte, key string) (firstParam []byte, err error) {
	found := false
	gotKey, param, rest, err := NextContentParam(value)
	for ; gotKey != nil && err == nil; gotKey, param, rest, err = NextContentParam(rest) {
		if !equalFold(gotKey, key) {
			continue
		}
		if found {
			return firstParam, errDuplicateKey
		}
		firstParam = param
		found = true
	}
	if err != nil {
		return nil, err
	}
	return firstParam, err
}

// partField returns the Content-Disposition field value of a part header block.
func partField(partHdr []byte) []byte {
	const key = "content-disposition"
	for len(partHdr) > 0 {
		eol := bytes.IndexByte(partHdr, '\n')
		line := partHdr
		if eol >= 0 {
			line, partHdr = partHdr[:eol], partHdr[eol+1:]
			if eol != 0 && line[eol-1] == '\r' {
				line = line[:eol-1]
			}
		} else {
			partHdr = nil
		}
		colon := bytes.IndexByte(line, ':')
		if colon > 0 && equalFold(line[:colon], key) {
			return line[colon+1:]
		}
	}
	return nil
}

// trimOWS trims optional whitespace off both ends of b, RFC 9110 5.6.3.
func trimOWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// equalFold compares b to key, case insensitively.
func equalFold(b []byte, key string) bool {
	return EqualFoldASCII(b2s(b), key)
}
