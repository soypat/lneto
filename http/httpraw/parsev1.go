package httpraw

import (
	"bytes"
	"errors"
	"strings"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

var (
	errNoProto = errors.New("missing protocol, HTTP/0.9 unsupported")
	// ErrNeedMoreData signals a parser was handed an incomplete buffer: append
	// more data to it and call again.
	ErrNeedMoreData = errors.New("need more data: cannot find trailing lf/delimiter")
	errNoBoundary   = errors.New("httpraw: multipart boundary not set")
	errUnparsed     = errors.New("need to finish parsing")
	errInvalidName  = errors.New("invalid header name")
	errInvalidValue = errors.New("invalid header value")

	errInvalidRequestLine  = errors.New("httpraw: invalid request line")
	errInvalidResponseLine = errors.New("httpraw: invalid response line")
	// ErrBufferExhausted signals a buffer with no room left for the data being
	// written and no permission to grow, see [KVBuffer.EnableBufferGrowth].
	// Enlarging the buffer handed to Reset is the only fix; a server answers it
	// on a request header with 431, RFC 6585 5.
	ErrBufferExhausted = errors.New("httpraw: buffer exhausted, increase size")
	// ErrHeaderTooMany signals a header block carrying more fields than
	// the buffer it is parsed into has room for, see [Header.Reset]. A server
	// answers it with 431, RFC 6585 5: no larger buffer is coming, so reading
	// the rest of the block would only spend memory on a request already lost.
	ErrHeaderTooMany = errors.New("httpraw: more header fields than buffer holds")
	errDuplicateHost = errors.New("httpraw: more than one Host field")
	errObsFold       = errors.New("httpraw: obs-fold in field value")
	errDuplicateKey  = errors.New("duplicate key")
	// Header.Set and Header.Add mangles the buffer.
	// Call them after retrieving the Body. Do not call them before parsing the header (why would you even do that?).
	errMangledBuffer    = errors.New("httpraw: mangled buffer")
	errNoCookies        = errors.New("no cookie found")
	errEmptyURI         = errors.New("empty URI")
	errLongStatusCode   = errors.New("long status code")
	errBadStatusCode    = errors.New("invalid status code")
	errAlreadyParsed    = errors.New("TryParse called after header parsed")
	errNeedMethodURI    = errors.New("need method/request URI to create request header")
	errBadStatusCodeTxt = errors.New("invalid status code or text")
	errCookiesParsed    = errors.New("cookies already parsed, reset before parsing again")
	errBufferTooLarge   = errors.New("httpraw: buffer exceeds max size (offsets are uint16)")
	errBadPercentEncode = errors.New("httpraw: invalid percent-encoding in URL")
	errBadDelimiter     = errors.New("httpraw: junk between multipart delimiter and part")
	errNoContentLength  = errors.New("httpraw: no Content-Length field")
	errBadContentLength = errors.New("httpraw: invalid Content-Length value")
	errBadParam         = errors.New("httpraw: invalid header field parameter")
)

var (
	// valueCtl matches the control bytes a field value may not hold, all but HTAB, RFC 9110 5.5.
	valueCtl = func() (bs internal.ByteSet) {
		bs.AddRange(0, '\t'-1)
		bs.AddRange('\t'+1, 0x1f)
		bs.Add("\x7f")
		return bs
	}()
	// notToken matches every byte that is not an RFC 9110 5.6.2 tchar.
	notToken = func() (bs internal.ByteSet) {
		bs.AddRange('0', '9')
		bs.AddRange('A', 'Z')
		bs.AddRange('a', 'z')
		bs.Add("!#$%&'*+-.^_`|~")
		bs.Invert()
		return bs
	}()
	// ctl matches RFC 5234 control bytes, bare CR and NUL included.
	ctl = func() (bs internal.ByteSet) {
		bs.AddRange(0, 0x1f)
		bs.Add("\x7f")
		return bs
	}()
	// notBchar matches every byte that is not an RFC 2046 5.1.1 multipart boundary bchar.
	notBchar = func() (bs internal.ByteSet) {
		bs.AddRange('0', '9')
		bs.AddRange('A', 'Z')
		bs.AddRange('a', 'z')
		bs.Add("'()+_,-./:=? ")
		bs.Invert()
		return bs
	}()
	// notScheme matches every byte that is not an RFC 3986 3.1 scheme char.
	notScheme = func() (bs internal.ByteSet) {
		bs.AddRange('0', '9')
		bs.AddRange('A', 'Z')
		bs.AddRange('a', 'z')
		bs.Add("+-.")
		bs.Invert()
		return bs
	}()
)

// isRequestTarget reports whether non-empty target has a request-target form, RFC 9112 3.2.
func isRequestTarget(method, target string) bool {
	// Query escapes are checked per parameter when decoded, as net/http does.
	path, _, _ := strings.Cut(target, "?")
	for i := 0; i < len(path); i++ {
		if path[i] != '%' {
			continue
		} else if i+2 >= len(path) {
			return false
		}
		_, okhi := unhexdigit(path[i+1])
		_, oklo := unhexdigit(path[i+2])
		if !okhi || !oklo {
			return false // pct-encoded = "%" HEXDIG HEXDIG, RFC 3986 2.1.
		}
		i += 2
	}
	if target[0] == '/' || target == "*" || method == "CONNECT" {
		return true // origin-form, asterisk-form, authority-form.
	}
	// absolute-form: scheme ":" with scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), RFC 3986 3.1.
	colon := strings.IndexByte(target, ':')
	alpha := target[0]|0x20 >= 'a' && target[0]|0x20 <= 'z'
	return colon > 0 && alpha && notScheme.IndexAny(target[:colon]) < 0
}

func protoIsV1(s string) bool {
	// HTTP-version = "HTTP/" DIGIT "." DIGIT, RFC 9112 2.3; any 1.x minor is processed as 1.1, RFC 9110 6.2.
	return len(s) == len(strHTTP1)+1 && s[:len(strHTTP1)] == strHTTP1 && s[len(strHTTP1)] >= '0' && s[len(strHTTP1)] <= '9'
}

type headerv1Buf struct {
	kv kvBuffer
	// buf[:len] holds entire HTTP header data, which may be normalized by [flags]. buf[off:len] holds data not yet processed during parsing.
	// buf []byte
	// offset into buf for parsing.
	off int
	// args contains key-value store.
	// headers []argsKV
}

// reset sets the buffer data and discards all parsed data. The field table is
// grown to match the new buffer's capacity and never shrinks, so a header
// reused across requests settles on its largest buffer and stops allocating.
func (h *headerv1Buf) reset(buf []byte, numHeaderCapacity int) {
	h.kv.Reset(buf, numHeaderCapacity)
	h.off = 0
}

type scannerState struct {
	err error

	// by checking whether the next line contains a colon or not to tell
	// it's a header entry or a multi line value of current header entry.
	// the side effect of this operation is that we know the index of the
	// next colon and new line, so this can be used during next iteration,
	// instead of find them again.
	nextColon   int
	nextNewLine int

	initialized bool
	// asResponse indicates we are parsing a response. Used to deal with obs-fold.
	asResponse bool
}

func (h *HeaderV1) parse(asResponse bool) (err error) {
	debuglog("http:firstline:start")
	err = h.parseFirstLine(asResponse)
	if err != nil {
		debuglog("http:firstline:err")
		return err
	}
	debuglog("http:firstline:done")
	err = h.parseNextHeaders(asResponse)
	debuglog("http:headers:done")
	return err
}

func (h *HeaderV1) parseFirstLine(asResponse bool) (err error) {
	if len(h.hbuf.kv.buf) > MaxKVBufferLen {
		return errBufferTooLarge // Offsets would overflow uint16 tokint.
	} else if h.Flags().HasAny(flagNoFirstLine) {
		return nil
	}
	h.hbuf.off = 0 // Parsing first line resets offset.
	h.hbuf.skipLeadingCRLF()
	if bytes.IndexByte(h.hbuf.offBuf(), '\n') < 0 {
		return ErrNeedMoreData // Incomplete line.
	}
	b := h.hbuf.scanLine()
	if len(b) < 5 {
		if asResponse {
			return errInvalidResponseLine
		}
		return errInvalidRequestLine
	}
	flags := h.Flags()
	if asResponse {
		h.proto, h.statusCode, h.statusText, flags, err = h.hbuf.parseFirstLineResponse(b, flags)
	} else {
		h.method, h.requestTarget, h.proto, flags, err = h.hbuf.parseFirstLineRequest(b, flags)
	}
	h.hbuf.kv.flags = flags
	return err
}

func (h *HeaderV1) parseNextHeaders(asResponse bool) error {
	ss := scannerState{asResponse: asResponse}
	h.hbuf.parseNextHeaders(&ss)
	if ss.err != nil {
		if ss.err != ErrNeedMoreData {
			h.hbuf.kv.flags |= flagConnClose // Incomplete is not invalid: more data may complete it. branch in membrowse implementation()
		}
		return ss.err
	}
	h.hbuf.kv.flags |= flagDoneParsingHeader
	return nil
}

func (hb *headerv1Buf) free() int { return hb.kv.BufferFree() }

func (hb *headerv1Buf) parseNextHeaders(ss *scannerState) {
	debuglog("http:nexthdr:loop")
	for kv := hb.next(ss); kv.isValidHeader(); kv = hb.next(ss) {
		if !hb.kv.canAddOneKV() {
			ss.err = ErrHeaderTooMany
			return
		} else if internal.EqualFoldASCII(b2s(hb.kv.musttoken(kv.key)), headerHost) {
			if hb.kv.flags&FlagHostParsed != 0 {
				// At most one Host field line, RFC 9112 3.2; responses held to it too, Host means nothing there.
				ss.err = errDuplicateHost
				return
			}
			hb.kv.flags |= FlagHostParsed
		}
		hb.kv.kvs = append(hb.kv.kvs, kv)
	}
	debuglog("http:nexthdr:done")
}

func (hb *headerv1Buf) offBuf() []byte {
	return hb.kv.buf[hb.off:]
}

func (hb *headerv1Buf) skipLeadingCRLF() {
	buf := hb.kv.buf
	for hb.off < len(buf) {
		if buf[hb.off] == '\n' {
			hb.off++
		} else if buf[hb.off] == '\r' && hb.off+1 < len(buf) && buf[hb.off+1] == '\n' {
			hb.off += 2
		} else {
			return // Empty line is CRLF or LF, RFC 9112 2.2; bare CR is not.
		}
	}
}

func (hb *headerv1Buf) scanLine() []byte {
	buf := hb.scanUntilByte('\n')
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1] // exclude carriage return.
	}
	if hb.off < len(hb.kv.buf) {
		hb.off++ // consume newline.
	}
	return buf
}

func (hb *headerv1Buf) scanUntilByte(c byte) []byte {
	buf := hb.offBuf()
	idx := bytes.IndexByte(buf, c)
	if idx >= 0 {
		buf = buf[:idx]
	}
	hb.off += len(buf)
	return buf
}

func (hb *headerv1Buf) parseFirstLineRequest(b []byte, initFlags Flags) (method, uri, proto view, flags Flags, err error) {
	debuglog("http:req:scan")
	flags = initFlags
	if ctl.IndexAny(b2s(b)) >= 0 {
		return method, uri, proto, flags, errInvalidRequestLine // No control bytes, bare CR included, RFC 9112 3.
	}
	debuglog("http:req:parse")

	methodEnd := max(0, bytes.IndexByte(b, ' '))
	if methodEnd == 0 || notToken.IndexAny(b2s(b[:methodEnd])) >= 0 {
		return method, uri, proto, flags, errInvalidRequestLine // Method is a token, RFC 9110 9.1.
	}
	reqURIEnd := bytes.IndexByte(b[methodEnd+1:], ' ')
	if reqURIEnd > 0 {
		reqURIEnd += methodEnd + 1
		uri = hb.kv.view(b[methodEnd+1 : reqURIEnd])
		proto = hb.kv.view(b[reqURIEnd+1:]) // Skip space before protocol.
		protoText := b2s(b[reqURIEnd+1:])
		if !protoIsV1(protoText) {
			// Refused here rather than after the fields: the field loop is nearly
			// all of the parse cost and none of it serves a version this type
			// does not speak. proto is set so the caller can name it, i.e: 505.
			method = hb.kv.view(b[:methodEnd])
			return method, uri, proto, flags | FlagNoHTTP11, lneto.ErrUnsupported
		} else if protoText == strHTTP10 {
			flags |= FlagNoHTTP11 // HTTP/1.0 defaults to closing; higher minors are 1.1, RFC 9110 6.2.
		}
	} else if reqURIEnd == 0 {
		return method, uri, proto, flags, errEmptyURI
	} else {
		// No version at all is a HTTP/0.9 simple-request, not a 1.x request-line,
		// RFC 9112 3. proto stays empty, telling it apart from a named version.
		uri = hb.kv.view(b[methodEnd+1:])
		method = hb.kv.view(b[:methodEnd])
		return method, uri, proto, flags | FlagNoHTTP11, lneto.ErrUnsupported
	}
	if !isRequestTarget(b2s(b[:methodEnd]), b2s(b[methodEnd+1:reqURIEnd])) {
		return method, uri, proto, flags, errInvalidRequestLine
	}
	method = hb.kv.view(b[:methodEnd])
	return method, uri, proto, flags, nil
}

func (hb *headerv1Buf) parseFirstLineResponse(b []byte, initFlags Flags) (proto, statusCode, statusText view, flags Flags, err error) {
	debuglog("http:resp:scan")
	flags = initFlags
	// HTAB allowed in reason-phrase, so reuse ctl excluding \t
	ctlSearch := b
	for len(ctlSearch) > 0 {
		idx := ctl.IndexAny(b2s(ctlSearch))
		if idx < 0 {
			break
		}
		if ctlSearch[idx] != '\t' {
			return proto, statusCode, statusText, flags, errInvalidResponseLine
		}
		ctlSearch = ctlSearch[idx+1:]
	}
	debuglog("http:resp:parse")

	// Parse protocol (e.g. "HTTP/1.1"), then status code, then status text.
	protoEnd := bytes.IndexByte(b, ' ')
	if protoEnd < 0 {
		return proto, statusCode, statusText, flags, errInvalidResponseLine
	}
	proto = hb.kv.view(b[:protoEnd]) // Set before version check so caller can name refused version.
	if !protoIsV1(b2s(b[:protoEnd])) {
		// Refused before the fields, as on the request side: a response naming
		// another version is not one this type can read.
		return proto, statusCode, statusText, flags | FlagNoHTTP11, lneto.ErrUnsupported
	} else if b2s(b[:protoEnd]) == strHTTP10 {
		flags |= FlagNoHTTP11 // HTTP/1.0 defaults to closing; higher minors are 1.1, RFC 9110 6.2.
	}
	b = b[protoEnd+1:] // Advance past protocol and space.

	codeEnd := bytes.IndexByte(b, ' ')
	if codeEnd < 0 {
		codeEnd = len(b) // Status text is optional.
	}
	code := b[:codeEnd]
	if len(code) > 3 {
		return proto, statusCode, statusText, flags, errLongStatusCode
	} else if len(code) < 3 {
		// status-code is 3DIGIT, RFC 9112 4. Empty would also have TryParse reparse the first line.
		return proto, statusCode, statusText, flags, errBadStatusCode
	}
	for i := range code {
		if code[i] > '9' || code[i] < '0' {
			debuglog("http:resp:invalid-code")
			return proto, statusCode, statusText, flags, errBadStatusCode
		}
	}
	statusCode = hb.kv.view(code)
	if codeEnd < len(b) {
		statusText = hb.kv.view(b[codeEnd+1:]) // Skip space before text.
	}
	debuglog("http:resp:done")
	return proto, statusCode, statusText, flags, nil
}

func (hb *headerv1Buf) next(ss *scannerState) pairKV {
	if !ss.initialized {
		ss.nextColon = -1
		ss.nextNewLine = -1
	}
	buf := hb.kv.buf[hb.off:]
	blen := len(buf)
	if blen >= 2 && buf[0] == '\r' && buf[1] == '\n' {
		hb.off += 2
		return hb.kv.noKV() // \r\n\r\n Ends header.
	} else if blen >= 1 && buf[0] == '\n' {
		hb.off += 1
		return hb.kv.noKV() // \n\n Ends header.
	} else if blen == 1 && buf[0] == '\r' {
		ss.err = ErrNeedMoreData // CR of the CRLF ending header, LF yet to arrive.
		return hb.kv.noKV()
	}

	// n is parsing offset. Will start by storing colon index.
	n := 0
	if ss.nextColon >= 0 {
		// Retake from last colon found.
		n = ss.nextColon
		ss.nextColon = -1
	} else {
		// Name ends at its first non-token byte, which must be the colon, RFC 9110 5.6.2.
		n = notToken.IndexAny(b2s(buf))
		if n < 0 {
			// Only token bytes yet: name split across reads.
			ss.err = ErrNeedMoreData
			return hb.kv.noKV()
		} else if n == 0 || buf[n] != ':' {
			// Empty name, newline before colon or invalid byte, i.e: whitespace before colon, RFC 9112 5.1.
			ss.err = errInvalidName
			return hb.kv.noKV()
		}
	}

	// Ready to store key..
	var resultKV pairKV
	resultKV.key = hb.kv.view(buf[:n])
	n++ // consume colon.
	valueStart := n

	// Find end of value. Values may be multiline, in which case we must treat newlines followed by whitespace as part of the value.

	for {
		i := valueCtl.IndexAny(b2s(buf[n:]))
		if i < 0 {
			ss.err = ErrNeedMoreData
			return hb.kv.noKV()
		}
		n += i
		eol := n
		if buf[n] == '\r' {
			n++ // CR may only precede LF, RFC 9110 5.5.
		}
		if n < len(buf) && buf[n] != '\n' {
			ss.err = errInvalidValue // CTL or bare CR.
			return hb.kv.noKV()
		} else if n+1 >= len(buf) {
			// CR or LF is last byte: can't know yet if LF or a folded line follows.
			ss.err = ErrNeedMoreData
			return hb.kv.noKV()
		}
		n++ // Index past the newly found newline.
		nextChar := buf[n]
		if nextChar != ' ' && nextChar != '\t' {
			break // End of value found.
		} else if !ss.asResponse || hb.kv.flags.HasAny(flagParseReadOnly) {
			// obs-fold smuggles CRLF into a value and hides the line after it, i.e: a second Host.
			ss.err = errObsFold
			return hb.kv.noKV()
		}
		for ; eol < n; eol++ {
			buf[eol] = ' ' // User agent replaces obs-fold with SP, RFC 9112 5.2.
		}
	}

	valueEnd := n - 1 // Trim newline.
	if valueEnd > valueStart && buf[valueEnd-1] == '\r' {
		valueEnd-- // Trim \r character if present before value.
	}
	// OWS around the value is not part of it, RFC 9112 5; a resumed parse sees an unfolded obs-fold as SP.
	for valueStart < valueEnd && (buf[valueStart] == ' ' || buf[valueStart] == '\t') {
		valueStart++
	}
	for valueEnd > valueStart && (buf[valueEnd-1] == ' ' || buf[valueEnd-1] == '\t') {
		valueEnd--
	}
	resultKV.value = hb.kv.view(buf[valueStart:valueEnd])
	hb.off += n
	return resultKV
}

// ConnectionClose returns true if 'Connection: close' header is set or if a invalid header was found.
func (h *HeaderV1) ConnectionClose() bool {
	flags := h.Flags()
	closed := flags.HasAny(flagConnClose) ||
		h.hasConnectionToken(strClose) ||
		(flags.HasAny(FlagNoHTTP11) && !h.hasConnectionToken(strKeepAlive))
	if closed {
		h.hbuf.kv.flags |= flagConnClose
	}
	return closed
}

// hasConnectionToken reports whether the Connection field lists token, which
// must be lowercase. The field name, its comma list and each token all compare
// case insensitively, RFC 9110 5.1 and 7.6.1.
func (h *HeaderV1) hasConnectionToken(token string) bool {
	kv := &h.hbuf.kv
	// Every Connection line, as field lines of one name form one list, RFC 9110 5.3.
	for i := kv.GetFoldIdxFrom(headerConnection, 0); i >= 0; i = kv.GetFoldIdxFrom(headerConnection, i+1) {
		value := kv.AtValue(i)
		for len(value) > 0 {
			item := value
			if comma := bytes.IndexByte(value, ','); comma >= 0 {
				item, value = value[:comma], value[comma+1:]
			} else {
				value = nil
			}
			if equalFold(trimOWS(item), token) {
				return true
			}
		}
	}
	return false
}

const enableDebug = internal.HeapAllocDebugging

func debuglog(msg string) {
	if enableDebug {
		internal.LogAllocs(msg)
	}
}
