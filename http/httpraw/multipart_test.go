package httpraw

import (
	"io"
	"strconv"
	"strings"
	"testing"
)

// A two part body: a text field and a PNG upload whose bytes contain CRLFs and
// even the boundary text, which must not desync the parser.
const (
	multiBoundary = "----abc123"
	multiBody     = "------abc123\r\n" +
		"Content-Disposition: form-data; name=caption\r\n" + // unquoted.
		"\r\n" +
		"hi there\r\n" +
		"------abc123\r\n" +
		"Content-Disposition: form-data; name=\"photo\"; filename=\"beach.png\"\r\n" +
		"Content-Type: image/png\r\n" +
		"\r\n" +
		"\x89PNG\r\n--not-the-boundary\r\n\x00\xff\r\n" +
		"------abc123--\r\n"
)

func TestMultipart_Table(t *testing.T) {
	buf := make([]byte, 64)
	tests := []struct {
		name         string
		line         string
		wantFilename string
		wantName     string
		wantErr      error
	}{
		{
			name:    "empty parameter name",
			line:    `form-data; =x` + "\r\n",
			wantErr: errBadParam,
		},
		{
			name:    "singled out word",
			line:    `multipart/form-data; x;` + "\r\n",
			wantErr: errBadParam,
		},
		{
			name:     "quoted, CRLF terminated (control)",
			line:     `form-data; name="file"; filename="admin"` + "\r\n",
			wantName: "file", wantFilename: "admin",
		},
		{
			name:     "CRLF terminated (wire format)",
			line:     `form-data; name="file"; filename=admin` + "\r\n",
			wantName: "file", wantFilename: "admin",
		},
		{
			name:     "LF terminated",
			line:     `form-data; name="file"; filename=admin` + "\n",
			wantName: "file", wantFilename: "admin",
		},
		{
			name:    "dupe name",
			line:    `form-data; name="file"; filename=admin; name="admin"` + "\n",
			wantErr: errDuplicateKey,
		},
		{
			name:    "dupe filename",
			line:    `form-data;filename=peter; name="file"; filename=admin` + "\n",
			wantErr: errDuplicateKey,
		},
		{
			name:    "singled out parameter key, no value",
			line:    `form-data;filename=peter; nam`,
			wantErr: errBadParam,
		},
		// Only a form-data disposition names a field, RFC 7578 4.2; net/http's FormName is empty otherwise.
		// Got name "admin" from a disposition with no type and from an attachment.
		{
			name: "no disposition type",
			line: `; name="admin"` + "\r\n",
		},
		{
			name: "attachment disposition",
			line: `attachment; name="admin"; filename=a` + "\r\n",
		},
		{
			name:     "form-data case insensitive",
			line:     `Form-Data; name=a` + "\r\n",
			wantName: "a",
		},
	}
	const boundary = "BOUND"

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf = append(buf[:0], "--"...)
			buf = append(buf, boundary...)
			buf = append(buf, "\r\nContent-Disposition: "...)
			buf = append(buf, tt.line...) // already ends in \r\n or \n

			buf = append(buf, "Content-Type: application/octet-stream\r\n\r\nhello\r\n"...)
			buf = append(buf, "--"...)
			buf = append(buf, boundary...)
			buf = append(buf, "--\r\n"...)
			var mp Multipart
			mp.Boundary = append(mp.Boundary, boundary...)
			var mh MultipartHeader
			n, err := mp.NextHeader(&mh, buf)
			if err != tt.wantErr {
				t.Fatalf("want error %v, got err %v", tt.wantErr, err)
			} else if err != nil {
				if n != 0 || len(mh.Filename) > 0 || len(mh.Name) > 0 {
					t.Errorf("expected no bytes read on error %d, file=%q name=%q", n, mh.Filename, mh.Name)
				}
				return
			} else if n == 0 {
				t.Error("no bytes parsed")
			} else if string(mh.Filename) != tt.wantFilename {
				t.Errorf("want filename %q, got %q", tt.wantFilename, mh.Filename)
			}
			if string(mh.Name) != tt.wantName {
				t.Errorf("want name %q, got %q", tt.wantName, mh.Name)
			}
		})
	}
}

func TestMultipartBoundary(t *testing.T) {
	var mp Multipart
	for _, test := range []struct {
		contentType string
		want        string
		wantErr     bool
	}{
		{contentType: "multipart/form-data; boundary=abc123", want: "abc123"},
		{contentType: "multipart/form-data; boundary=\"a b\"", want: "a b"},
		{contentType: "multipart/form-data; charset=utf-8; boundary=xyz", want: "xyz"},
		{contentType: "multipart/form-data; BOUNDARY=xyz", want: "xyz"},   // Keys are case insensitive.
		{contentType: "multipart/form-data", wantErr: true},               // Absent, RFC 2046 5.1.1 requires it.
		{contentType: "application/x-www-form-urlencoded", wantErr: true}, // Not multipart at all.
		{contentType: "multipart/form-data; boundary=", wantErr: true},    // Empty matches every "--".
		// boundary is RFC 2046 5.1.1 bchars, not ending in SP; mime trims \f, splitting the body elsewhere.
		// Got boundary "\f0" and "a\\b" accepted.
		{contentType: "multipart/form-data; boundary=\f0", wantErr: true},
		{contentType: "multipart/form-data; boundary=\"a\\b\"", wantErr: true},
		{contentType: "multipart/form-data; boundary=\"a \"", wantErr: true},
		{contentType: "multipart/form-data; boundary=\"'()+_,-./:=? Az9\"", want: "'()+_,-./:=? Az9"},
	} {
		err := mp.SetContentType([]byte(test.contentType))
		if test.wantErr {
			if err == nil {
				t.Errorf("%q: want error, got boundary %q", test.contentType, mp.Boundary)
			}
			continue
		} else if err != nil {
			t.Errorf("%q: %s", test.contentType, err)
			continue
		}
		got := string(mp.Boundary)
		if got != test.want {
			t.Errorf("%q: want %q, got %q", test.contentType, test.want, got)
		}
	}
}

func TestMediaTypeIs(t *testing.T) {
	for _, test := range []struct {
		value string
		media string
		want  bool
	}{
		{value: "text/plain", media: "text/plain", want: true},
		{value: "text/plain; charset=utf-8", media: "text/plain", want: true},
		{value: "text/plain;charset=utf-8", media: "text/plain", want: true},
		{value: "Text/Plain", media: "text/plain", want: true}, // Case insensitive, RFC 9110 8.3.1.
		{value: " text/plain ; x=1", media: "text/plain", want: true},
		{value: "text/plain", media: "text/html"},
		{value: "text/plainish", media: "text/plain"}, // Prefix must not match.
		{value: "", media: "text/plain"},
		{value: "multipart/form-data; boundary=abc", media: "multipart/form-data", want: true},
	} {
		if got := MediaTypeIs([]byte(test.value), test.media); got != test.want {
			t.Errorf("%q is %q: want %v, got %v", test.value, test.media, test.want, got)
		}
	}
}

func TestContentParam(t *testing.T) {
	for i, test := range []struct {
		value   string
		key     string
		want    string
		wantErr error
	}{
		0: {value: "text/plain; charset=utf-8", key: "charset", want: "utf-8"},
		1: {value: "text/plain;charset=utf-8", key: "charset", want: "utf-8"}, // No space.
		2: {value: "text/plain; charset=\"utf-8\"", key: "charset", want: "utf-8"},
		3: {value: "form-data; name=\"photo\"; filename=\"a;b.png\"", key: "filename", want: "a;b.png"},
		4: {value: "form-data; name=\"photo\"", key: "nope", want: ""},
		5: {value: "form-data; names=x; name=y", key: "name", want: "y"}, // Prefix must not match.
		6: {value: "text/plain", key: "charset", want: ""},
		// Quoted-pairs do not end a quoted string and are left escaped, RFC 9110 5.6.4.
		7:  {value: `form-data; filename="a\".php"`, key: "filename", want: `a\".php`},
		8:  {value: `form-data; filename="a\\"; name=x`, key: "name", want: "x"},
		9:  {value: `form-data; filename="a\"`, key: "filename", wantErr: errBadParam}, // Unterminated.
		10: {value: "form-data; name=x; name=y", key: "name", wantErr: errDuplicateKey},
		// A parameter without value fails closed like mime.ParseMediaType, so no duplicate is picked.
		11: {value: "form-data; b; name=x; name=y", key: "name", wantErr: errBadParam},
		12: {value: "multipart/form-data; x;", key: "x", wantErr: errBadParam},
		13: {value: "multipart/form-data; x;", key: "name", wantErr: errBadParam},
	} {
		got, err := contentParam([]byte(test.value), test.key)
		if err != test.wantErr {
			t.Errorf("%d `%s` want error %v, got %v", i, test.value, test.wantErr, err)
		} else if err != nil {
			if err != errDuplicateKey && got != nil {
				t.Errorf("%d `%s` expected nil result on error %s", i, test.value, got)
			}
			continue
		} else if string(got) != test.want {
			t.Errorf("%d `%s` key %q: want %q, got %q", i, test.value, test.key, test.want, got)
		}
	}
}

func TestNextContentParam(t *testing.T) {
	for _, test := range []struct {
		value   string
		want    string // Parameters yielded as "key=value" joined by '|'.
		wantErr bool
	}{
		{value: "text/plain; charset=utf-8; q=1", want: "charset=utf-8|q=1"},
		{value: "text/plain;charset=utf-8", want: "charset=utf-8"},
		{value: `form-data; name="a;b"; filename="x\".y"`, want: `name=a;b|filename=x\".y`},
		{value: "text/plain", want: ""},
		{value: "text/plain;", want: ""}, // Trailing semicolon ends parameters.
		{value: "form-data; b; name=x", want: "", wantErr: true},
		{value: `form-data; name=x; filename="a`, want: "name=x", wantErr: true},
		// parameter is token "=" ( token / quoted-string ), RFC 9110 5.6.6; mime.ParseMediaType refuses the rest.
		// Got name `0"`, "a b" and "" yielded, junk after a quoted-string ignored.
		{value: `form-data; name=0"`, want: "", wantErr: true},
		{value: `form-data; name=a b`, want: "", wantErr: true},
		{value: `form-data; name=`, want: "", wantErr: true},
		{value: `form-data; name="a"b; filename=x`, want: "", wantErr: true},
		{value: `form-data; n"ame=a`, want: "", wantErr: true},
		{value: `form-data; name="a" ; filename=x`, want: "name=a|filename=x"},
	} {
		var got []string
		key, val, rest, err := NextContentParam([]byte(test.value))
		for ; key != nil; key, val, rest, err = NextContentParam(rest) {
			got = append(got, string(key)+"="+string(val))
		}
		if joined := strings.Join(got, "|"); joined != test.want || (err != nil) != test.wantErr {
			t.Errorf("%q: want %q err=%v, got %q err=%v", test.value, test.want, test.wantErr, joined, err)
		}
	}
}

func TestNextPartHeader(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	parsed, err := m.NextHeader(&hdr, []byte(multiBody))
	if err != nil {
		t.Fatal(err)
	}
	const wantHdr = "Content-Disposition: form-data; name=caption\r\n"
	if string(hdr.PartView) != wantHdr {
		t.Errorf("want header %q, got %q", wantHdr, hdr.PartView)
	}
	if string(hdr.Name) != "caption" {
		t.Errorf("want name %q, got %q", "caption", hdr.Name)
	}
	if len(hdr.Filename) != 0 {
		t.Errorf("want no filename for a non file part, got %q", hdr.Filename)
	}
	if !strings.HasPrefix(multiBody[parsed:], "hi there\r\n") {
		t.Errorf("want rest at part body, got %q", multiBody[parsed:])
	}
}

// Names and filenames must outlive the buffer they were parsed from, so a
// caller may compact it and read more without losing the part it is reading.
func TestNextPartHeaderOutlivesBuffer(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	data := []byte(multiBody)
	var hdr MultipartHeader
	if _, err := m.NextHeader(&hdr, data); err != nil {
		t.Fatal(err)
	}
	for i := range data {
		data[i] = 'x' // Buffer reused for the next read.
	}
	if string(hdr.Name) != "caption" {
		t.Errorf("want name %q to survive the buffer, got %q", "caption", hdr.Name)
	}
}

// Incomplete data must ask for more, never guess.
func TestNextPartHeaderNeedMore(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	for _, data := range []string{
		"",
		"------abc",        // Delimiter cut short.
		"------abc123\r\n", // No header block yet.
		"------abc123\r\nContent-Disposition: form-", // Header block unterminated.
	} {
		var hdr MultipartHeader
		parsed, err := m.NextHeader(&hdr, []byte(data))
		if parsed != 0 || err != ErrNeedMoreData {
			t.Errorf("%q: want (0, ErrNeedMoreData), got (%d, %v)", data, parsed, err)
		}
	}
}

// Junk between the delimiter and the part header is a multipart framing error,
// not a header field name error.
func TestNextPartHeaderJunk(t *testing.T) {
	m := Multipart{Boundary: []byte("abc")}
	var hdr MultipartHeader
	if _, err := m.NextHeader(&hdr, []byte("--abcX\r\nA: b\r\n\r\n")); err != errBadDelimiter {
		t.Errorf("want errBadDelimiter, got %v", err)
	}
}

// A delimiter begins a line, RFC 2046 5.1.1: "x--abc" is preamble, the part is "real".
// Got part "admin": a delimiter was matched mid-line, which mime/multipart skips as preamble.
func TestNextPartHeaderMidLine(t *testing.T) {
	m := Multipart{Boundary: []byte("abc")}
	var hdr MultipartHeader
	data := "x--abc\r\nContent-Disposition: form-data; name=admin\r\n\r\nv\r\n" +
		"--abc\r\nContent-Disposition: form-data; name=real\r\n\r\n"
	if _, err := m.NextHeader(&hdr, []byte(data)); err != nil {
		t.Fatal(err)
	} else if string(hdr.Name) != "real" {
		t.Errorf("want name %q, got %q", "real", hdr.Name)
	}
}

// A part may have no fields, RFC 2046 5.1.1: its content starts after the blank line, CRLF or LF.
// Got name "admin": the content was read as the part's header block.
func TestNextPartHeaderNoFields(t *testing.T) {
	m := Multipart{Boundary: []byte("abc")}
	var hdr MultipartHeader
	const content = "Content-Disposition: form-data; name=admin\r\n\r\ntrue\r\n--abc--"
	for _, head := range []string{"--abc\r\n\r\n", "--abc\r\n\n"} {
		parsed, err := m.NextHeader(&hdr, []byte(head+content))
		if err != nil {
			t.Fatal(err)
		} else if len(hdr.Name) > 0 || parsed != len(head) {
			t.Errorf("%q: want no name and content at %d, got name %q at %d", head, len(head), hdr.Name, parsed)
		}
	}
}

// The closing delimiter ends iteration.
func TestNextPartHeaderEnd(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	if _, err := m.NextHeader(&hdr, []byte("------abc123--\r\n")); err != io.EOF {
		t.Errorf("want io.EOF, got %v", err)
	}
}

func TestNextPartBody(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	parsed, err := m.NextHeader(&hdr, []byte(multiBody))
	if err != nil {
		t.Fatal(err)
	}
	rest := multiBody[parsed:]
	bodyLen, restOff, done := m.NextBody([]byte(rest))
	if !done {
		t.Fatal("want the part to end within the buffer")
	}
	if rest[:bodyLen] != "hi there" {
		t.Errorf("want body %q, got %q", "hi there", rest[:bodyLen])
	}
	if !strings.HasPrefix(rest[restOff:], "------abc123\r\n") {
		t.Errorf("want rest at next delimiter, got %q", rest[restOff:])
	}
}

// A part whose bytes contain CRLFs and boundary-like text must survive intact.
func TestNextPartBodyBinary(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	rest := []byte(multiBody)
	var hdr MultipartHeader
	parsed, err := m.NextHeader(&hdr, rest) // caption part.
	if err != nil {
		t.Fatal(err)
	}
	_, restOff, _ := m.NextBody(rest[parsed:])
	rest = rest[parsed+restOff:]
	parsed, err = m.NextHeader(&hdr, rest) // photo part.
	if err != nil {
		t.Fatal(err)
	}
	rest = rest[parsed:]
	bodyLen, restOff, done := m.NextBody(rest)
	if !done {
		t.Fatal("want the part to end within the buffer")
	}
	const want = "\x89PNG\r\n--not-the-boundary\r\n\x00\xff"
	if string(rest[:bodyLen]) != want {
		t.Errorf("want body %q, got %q", want, rest[:bodyLen])
	}
	if _, err = m.NextHeader(&hdr, rest[restOff:]); err != io.EOF {
		t.Errorf("want io.EOF after last part, got %v", err)
	}
}

// A delimiter split across two reads must not be mistaken for part data: the
// tail is held back until proven not to be a delimiter.
func TestNextPartBodySplitDelimiter(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	const part = "hi there"
	full := part + "\r\n------abc123\r\n"
	for split := 1; split < len(full); split++ {
		data := full[:split]
		bodyLen, restOff, done := m.NextBody([]byte(data))
		if done {
			continue // Whole delimiter already present, nothing to prove.
		}
		if bodyLen > len(part) {
			t.Fatalf("split %d: emitted %q, past the end of the part", split, data[:bodyLen])
		}
		if data[:bodyLen]+data[restOff:] != data {
			t.Fatalf("split %d: body+rest %q%q does not reconstruct input", split, data[:bodyLen], data[restOff:])
		}
	}
}

// A part may omit its body, RFC 2046 5.1.1: the blank line's CRLF is then the next delimiter's.
// Got the whole part "admin" read as content of the one before it.
func TestNextPartBodyOmitted(t *testing.T) {
	const head = "--abc\r\nContent-Disposition: form-data; name=a\r\n\r\n"
	const next = "--abc\r\nContent-Disposition: form-data; name=admin\r\n\r\ntrue\r\n--abc--"
	m := Multipart{Boundary: []byte("abc")}
	var hdr MultipartHeader
	for split := 0; split <= len(next); split++ {
		if _, err := m.NextHeader(&hdr, []byte(head)); err != nil {
			t.Fatal(err)
		}
		bodyLen, restOff, done := m.NextBody([]byte(next[:split]))
		if bodyLen == 0 && !done {
			bodyLen, restOff, done = m.NextBody([]byte(next)) // Delimiter split across reads.
		}
		if bodyLen != 0 || restOff != 0 || !done {
			t.Fatalf("split %d: want empty body, got bodyLen=%d restOff=%d done=%v", split, bodyLen, restOff, done)
		}
	}
	// Compacting "x" away leaves content at the front of the buffer that begins no line.
	if _, err := m.NextHeader(&hdr, []byte(head)); err != nil {
		t.Fatal(err)
	}
	_, restOff, _ := m.NextBody([]byte("x--abcd"))
	if bodyLen, _, _ := m.NextBody([]byte("x--abcd\r\n--abc--")[restOff:]); restOff != 1 || bodyLen != len("--abcd") {
		t.Errorf("want mid-line delimiter kept as content, got restOff=%d bodyLen=%d", restOff, bodyLen)
	}
}

// A file part carries both parameters, and the raw block stays available.
// A malformed Content-Disposition fails the part and leaves dst reset, as NextHeader documents.
func TestNextHeaderBadParamResets(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	part := "--" + multiBoundary + "\r\nContent-Disposition: form-data; name=x; bad\r\n\r\nhi\r\n"
	_, err := m.NextHeader(&hdr, []byte(part))
	if err == nil {
		t.Fatal("want error for parameter without value")
	} else if len(hdr.Name) != 0 || hdr.PartView != nil {
		t.Errorf("want dst reset on error, got name %q view %q", hdr.Name, hdr.PartView)
	}
}

func TestNextHeaderFilePart(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	parsed, err := m.NextHeader(&hdr, []byte(multiBody)) // caption part.
	if err != nil {
		t.Fatal(err)
	}
	rest := []byte(multiBody[parsed:])
	_, restOff, _ := m.NextBody(rest)
	if _, err = m.NextHeader(&hdr, rest[restOff:]); err != nil { // photo part.
		t.Fatal(err)
	}
	if got := string(hdr.Name); got != "photo" {
		t.Errorf("want name %q, got %q", "photo", got)
	}
	if got := string(hdr.Filename); got != "beach.png" {
		t.Errorf("want filename %q, got %q", "beach.png", got)
	}
	if !strings.Contains(string(hdr.PartView), "Content-Type: image/png") {
		t.Errorf("want the raw block to hold every field, got %q", hdr.PartView)
	}
}

// A failed call must not leave the previous part's fields behind.
func TestNextHeaderResetsOnError(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	var hdr MultipartHeader
	if _, err := m.NextHeader(&hdr, []byte(multiBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.NextHeader(&hdr, []byte("------abc123--\r\n")); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if hdr.PartView != nil || len(hdr.Name) != 0 || len(hdr.Filename) != 0 {
		t.Errorf("want cleared header on error, got %+v", hdr)
	}
}

// A header reused across parts must stop allocating once its name and filename
// buffers are big enough.
func TestNextHeaderReuseNoAlloc(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	data := []byte(multiBody)
	var hdr MultipartHeader
	allocs := testing.AllocsPerRun(10, func() {
		if _, err := m.NextHeader(&hdr, data); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("want a reused header to allocate 0 times, got %v", allocs)
	}
}

// The whole loop, as a caller writes it over a buffer it compacts.
func TestMultipartLoop(t *testing.T) {
	m := Multipart{Boundary: []byte(multiBoundary)}
	rest := []byte(multiBody)
	var got []string
	var hdr MultipartHeader
	for {
		parsed, err := m.NextHeader(&hdr, rest)
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err) // ErrNeedMoreData: header must complete within the buffer.
		}
		name := string(hdr.Name)
		total := 0
		rest = rest[parsed:]
		for {
			bodyLen, restOff, done := m.NextBody(rest)
			total += bodyLen
			rest = rest[restOff:]
			if done {
				break
			}
			t.Fatal("part must complete within the buffer")
		}
		got = append(got, name+":"+strconv.Itoa(total))
	}
	want := "caption:8|photo:28"
	if strings.Join(got, "|") != want {
		t.Errorf("want %q, got %q", want, strings.Join(got, "|"))
	}
}
