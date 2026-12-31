package httpraw

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/soypat/lneto"
)

// defaultKVCap is the key/value table size tests hand to Reset. A Reset with 0
// preserves whatever capacity the value already had, which is what production
// code wants on reuse but leaves a fresh value unable to hold a single pair when
// growth is disabled, see [Form.Reset].
const defaultKVCap = 16

func TestHeaderV1ReadParse_table(t *testing.T) {
	const (
		req           = "GET / HTTP/1.1\r\n"
		rsp           = "HTTP/1.1 200 OK\r\n"
		maxNumHeaders = 4
		closed        = 1
		keepalive     = 2
	)
	var tests = []struct {
		name           string
		header         string
		wantParseErr   error
		asResponse     bool
		readOnly       bool
		checkCloseConn int
		checkKeys      [][2]string
		checkTarget    string
		checkProto     string
	}{
		// Leading empty lines.
		{name: "1 leading empty line", header: "\r\n" + req + "\r\n"},
		{name: "2 leading empty lines", header: "\r\n\r\n" + req + "\r\n"},
		{name: "1 leading empty line resp", header: "\r\n" + rsp + "\r\n", asResponse: true},
		{name: "2 leading empty lines resp", header: "\r\n\r\n" + rsp + "\r\n", asResponse: true},
		// status-code is 3DIGIT, RFC 9112 4.
		{name: "status code empty", header: "HTTP/1.0 \nX:1\r\n\r\n", asResponse: true, wantParseErr: errBadStatusCode},
		{name: "status code short", header: "HTTP/1.1 20 OK\r\n\r\n", asResponse: true, wantParseErr: errBadStatusCode},
		// Duplicate host.
		{name: "dupe host", header: req + "Host:1\r\nHost:2\r\n\r\n", wantParseErr: errDuplicateHost},
		{name: "dupe host case insensitive", header: req + "host:1\r\nHost:2\r\n\r\n", wantParseErr: errDuplicateHost},
		// Field value is VCHAR, obs-text, SP and HTAB only, RFC 9110 5.5.
		{name: "value htab", header: req + "X: a\tb\r\n\r\n", checkKeys: [][2]string{{"X", "a\tb"}}},
		{name: "value obs-text", header: req + "X: a\x80b\r\n\r\n", checkKeys: [][2]string{{"X", "a\x80b"}}},
		{name: "value ctl", header: req + "X: a\x10b\r\n\r\n", wantParseErr: errInvalidValue},
		{name: "value del", header: req + "X: a\x7fb\r\n\r\n", wantParseErr: errInvalidValue},
		// OWS before and after a field value is not part of it, RFC 9112 5.
		// Got "\tv \t" and "h ": only leading SP was trimmed.
		{name: "value ows", header: req + "X: \tv \t\r\n\r\n", checkKeys: [][2]string{{"X", "v"}}},
		{name: "value ows host", header: req + "Host: h \r\n\r\n", checkKeys: [][2]string{{"Host", "h"}}},
		{name: "value ows only", header: req + "X: \t \r\n\r\n", checkKeys: [][2]string{{"X", ""}}},
		// obs-fold: server rejects, user agent replaces with SP, RFC 9112 5.2.
		{name: "obs-fold req sp", header: req + "X: a\r\n b\r\n\r\n", wantParseErr: errObsFold},
		{name: "obs-fold req htab", header: req + "X: a\r\n\tb\r\n\r\n", wantParseErr: errObsFold},
		{name: "obs-fold req bare lf", header: req + "X: a\n b\r\n\r\n", wantParseErr: errObsFold},
		{name: "obs-fold req hides dupe host", header: req + "Host: a\r\n Host: b\r\n\r\n", wantParseErr: errObsFold},
		{name: "obs-fold resp sp", header: rsp + "X: a\r\n b\r\n\r\n", asResponse: true, checkKeys: [][2]string{{"X", "a   b"}}},
		{name: "obs-fold resp bare lf", header: rsp + "X: a\n\tb\r\nY: c\r\n\r\n", asResponse: true, checkKeys: [][2]string{{"X", "a \tb"}, {"Y", "c"}}},
		{name: "obs-fold resp twice", header: rsp + "X: a\r\n b\r\n c\r\n\r\n", asResponse: true, checkKeys: [][2]string{{"X", "a   b   c"}}},
		{name: "obs-fold resp leading", header: rsp + "X:\r\n b\r\n\r\n", asResponse: true, checkKeys: [][2]string{{"X", "b"}}},
		{name: "obs-fold resp host", header: rsp + "Host: a\r\n Host: b\r\n\r\n", asResponse: true, checkKeys: [][2]string{{"Host", "a   Host: b"}}},
		// Read-only parse fails where it would have to write.
		{name: "read-only obs-fold resp", header: rsp + "X: a\r\n b\r\n\r\n", asResponse: true, readOnly: true, wantParseErr: errObsFold},
		{name: "read-only obs-fold req", header: req + "X: a\r\n b\r\n\r\n", readOnly: true, wantParseErr: errObsFold},
		{name: "read-only resp", header: rsp + "X: a\r\n\r\n", asResponse: true, readOnly: true, checkKeys: [][2]string{{"X", "a"}}},
		// Version.
		{name: "bad req version 2.0", header: "GET / HTTP/2.0\r\n\r\n", wantParseErr: lneto.ErrUnsupported},
		{name: "bad req version 1.10", header: "GET / HTTP/1.10\r\n\r\n", wantParseErr: lneto.ErrUnsupported},
		{name: "bad resp version 2.0", header: "HTTP/2.0 200 OK\r\n\r\n", asResponse: true, wantParseErr: lneto.ErrUnsupported},
		{name: "bad resp version 1.10", header: "HTTP/1.10 200 OK\r\n\r\n", asResponse: true, wantParseErr: lneto.ErrUnsupported},
		{name: "req proto", header: "GET / HTTP/1.0\r\n\r\n", checkProto: "HTTP/1.0"},
		{name: "resp proto", header: "HTTP/1.0 200 OK\r\n\r\n", asResponse: true, checkProto: "HTTP/1.0"},
		// Request-target is origin, absolute, authority (CONNECT) or asterisk form, RFC 9112 3.2.
		{name: "target origin", header: "GET /a?b=1 HTTP/1.1\r\n\r\n", checkTarget: "/a?b=1"},
		{name: "target asterisk", header: "OPTIONS * HTTP/1.1\r\n\r\n", checkTarget: "*"},
		{name: "target absolute", header: "GET http://h/x HTTP/1.1\r\n\r\n", checkTarget: "http://h/x"},
		{name: "target absolute scheme chars", header: "GET a+b-c.1:x HTTP/1.1\r\n\r\n", checkTarget: "a+b-c.1:x"},
		{name: "target authority", header: "CONNECT h:443 HTTP/1.1\r\n\r\n", checkTarget: "h:443"},
		{name: "target authority ip", header: "CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", checkTarget: "127.0.0.1:443"},
		{name: "target no form", header: "GET 0 HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target relative", header: "GET a/b HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target empty scheme", header: "GET :x HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target scheme digit first", header: "GET 1http://h/ HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target scheme bad char", header: "GET h_t:x HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target double asterisk", header: "GET ** HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		// Path pct-encoded is "%" HEXDIG HEXDIG, RFC 3986 2.1; query escapes are checked on decode, as net/http does.
		{name: "target pct", header: "GET /a%2Fb HTTP/1.1\r\n\r\n", checkTarget: "/a%2Fb"},
		{name: "target pct query lenient", header: "GET /a?b=% HTTP/1.1\r\n\r\n", checkTarget: "/a?b=%"},
		{name: "target pct truncated", header: "GET /% HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target pct one digit", header: "GET /%2 HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target pct not hex", header: "GET /%zz HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target pct before query", header: "GET /%?b=1 HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
		{name: "target pct absolute", header: "GET http://h/%G0 HTTP/1.1\r\n\r\n", wantParseErr: errInvalidRequestLine},
	}
	var header, incremental HeaderV1
	header.Reset(make([]byte, 256), maxNumHeaders)
	incrBuf := make([]byte, 0, 256)
	check := func(t *testing.T, header *HeaderV1, test int) {
		t.Helper()
		if tc := tests[test]; tc.checkCloseConn != 0 && header.ConnectionClose() != (tc.checkCloseConn == closed) {
			t.Errorf("want connclosed=%v, got %v", tc.checkCloseConn == closed, header.ConnectionClose())
		}
		for _, key := range tests[test].checkKeys {
			got := header.Get(key[0])
			if b2s(got) != key[1] {
				t.Errorf("key=%q got %q, want %q", key[0], got, key[1])
			}
		}
		if want := tests[test].checkTarget; want != "" && b2s(header.RequestTarget()) != want {
			t.Errorf("want target %q, got %q", want, header.RequestTarget())
		}
		if want := tests[test].checkProto; want != "" && b2s(header.Protocol()) != want {
			t.Errorf("want proto %q, got %q", want, header.Protocol())
		}
	}
	for i, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header.ConfigParseReadOnly(test.readOnly)
			err := header.ParseBytes(test.asResponse, s2b(test.header))
			if err != test.wantParseErr {
				t.Fatalf("want parse error %v, got %v", test.wantParseErr, err)
			} else if err == nil {
				check(t, &header, i)
			}
			// Same outcome when fed one byte per TryParse.
			incremental.ConfigParseReadOnly(test.readOnly)
			incremental.Reset(incrBuf[:0], maxNumHeaders)
			needMore := true
			for j := 0; needMore && j < len(test.header); j++ {
				if err = incremental.ReadFromBytes(s2b(test.header[j : j+1])); err != nil {
					t.Fatal(err)
				}
				needMore, err = incremental.TryParse(test.asResponse)
			}
			if err != test.wantParseErr {
				t.Fatalf("incremental: want parse error %v, got %v", test.wantParseErr, err)
			} else if err == nil {
				check(t, &incremental, i)
			}
		})
	}
}

func s2b(str string) []byte {
	return unsafe.Slice(unsafe.StringData(str), len(str))
}

// Get, GetFold and ForEach agree with a reference model after Add, Set, Add sequences.
// Keys in a row differ by more than case so GetFold of a case-swapped key must equal Get.
func TestHeaderV1AddSetGet_table(t *testing.T) {
	type kv struct {
		k, v string
	}
	kvs := func(pairs ...string) []kv {
		list := make([]kv, len(pairs))
		for i := range pairs {
			k, v, _ := strings.Cut(pairs[i], ":")
			list[i] = kv{k: k, v: v}
		}
		return list
	}
	var tests = []struct {
		name  string
		adds  []kv
		sets  []kv
		adds2 []kv
	}{
		{name: "add", adds: kvs("a:b")},
		{name: "add dupe first wins", adds: kvs("A:1", "A:22")},
		{name: "set absent", sets: kvs("C:z")},
		{name: "set replaces dupes", adds: kvs("A:1", "A:22"), sets: kvs("A:3")},
		{name: "set grows value", adds: kvs("A:1", "B:x"), sets: kvs("A:longer")},
		{name: "add after set", adds: kvs("A:1"), sets: kvs("A:2"), adds2: kvs("A:3")},
		// Set reuses "A:1" and invalidates "A:22"; GetFold stopped at the invalidated pair, missing "B".
		{name: "key after invalidated", adds: kvs("A:1", "A:22", "B:x"), sets: kvs("A:1")},
	}
	buf := make([]byte, 0, 1024)
	var header HeaderV1
	ref := make(map[string]string) // Value Get must return: first added, or last set.
	refN := make(map[string]int)   // Pairs ForEach must visit per key.
	gotN := make(map[string]int)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header.Reset(buf[:0], 16)
			clear(ref)
			clear(refN)
			clear(gotN)
			add := func(pairs []kv) {
				for _, p := range pairs {
					header.Add(p.k, p.v)
					if _, ok := ref[p.k]; !ok {
						ref[p.k] = p.v
					}
					refN[p.k]++
				}
			}
			add(test.adds)
			for _, p := range test.sets {
				header.Set(p.k, p.v)
				ref[p.k] = p.v
				refN[p.k] = 1
			}
			add(test.adds2)
			for k, want := range ref {
				if got := header.Get(k); string(got) != want {
					t.Errorf("Get(%q) want %q, got %q", k, want, got)
				}
				swapped := strings.ToUpper(k)
				if swapped == k {
					swapped = strings.ToLower(k)
				}
				if got := header.GetFold(swapped); string(got) != want {
					t.Errorf("GetFold(%q) want %q, got %q", swapped, want, got)
				}
			}
			header.ForEach(func(k, v []byte) bool {
				gotN[string(k)]++
				return true
			})
			if !maps.Equal(gotN, refN) {
				t.Errorf("ForEach pairs per key want %v, got %v", refN, gotN)
			}
		})
	}
}

func TestHeaderParseRequest(t *testing.T) {
	const (
		wantMethod  = "GET"
		wantURI     = "/data/set"
		wantMessage = "hello world!"
		asRequest   = false
		asResponse  = true
	)
	req, err := http.NewRequest(wantMethod, wantURI, strings.NewReader(wantMessage))
	if err != nil {
		t.Fatal(err)
	}
	var wantCookie http.Cookie
	wantCookie.SameSite = http.SameSiteLaxMode
	wantCookie.MaxAge = 360000
	wantCookie.Name = "key"
	wantCookie.Value = "value"
	wantCookie.Expires = time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	wantCookie.Domain = "DOM"
	wantCookie.HttpOnly = true
	wantCookie.Secure = true
	wantCookie.Path = "/abc"
	req.Header.Set("Cookie", wantCookie.String())
	t.Log("valid cookie:", wantCookie.Valid() == nil, wantCookie.String())

	var buf bytes.Buffer
	req.Write(&buf)
	var hdr HeaderV1
	msg := buf.Bytes()

	err = hdr.ParseBytes(asRequest, msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(hdr.Method()) != wantMethod {
		t.Errorf("want method %s, got %q", wantMethod, hdr.Method())
	}
	if !bytes.Equal(hdr.RequestTarget(), []byte(wantURI)) {
		t.Errorf("want request URI %q, got %q", wantURI, hdr.RequestTarget())
	}
	contentLength, _ := strconv.Atoi(string(hdr.Get("Content-Length")))
	if contentLength != len(wantMessage) {
		t.Errorf("want Content-Length %d, got %d", len(wantMessage), contentLength)
	}
	var c Cookie
	cookie := hdr.Get("Cookie")
	c.Reset(cookie, defaultKVCap)
	err = c.Parse()
	if err != nil {
		t.Error(err)
	}
	key := string(c.Name())
	if key != wantCookie.Name {
		t.Errorf("want cookie key %q, got %q", wantCookie.Name, key)
	}
	value := string(c.Value())
	if value != wantCookie.Value {
		t.Errorf("want cookie key %q, got %q", wantCookie.Value, value)
	}
	domain := string(c.Get("Domain"))
	if domain != wantCookie.Domain {
		t.Errorf("want domain %q, got %q", wantCookie.Domain, domain)
	}
	httpOnly := c.HasKeyOrSingleValue("HttpOnly")
	if httpOnly != wantCookie.HttpOnly {
		t.Errorf("want cookie HttpOnly %v, got %v", wantCookie.HttpOnly, httpOnly)
	}
	secure := c.HasKeyOrSingleValue("Secure")
	if secure != wantCookie.Secure {
		t.Errorf("want cookie HttpOnly %v, got %v", wantCookie.Secure, secure)
	}
	samesite := string(c.Get("SameSite"))
	if samesite != strSameSite(wantCookie.SameSite) {
		t.Errorf("want cookie SameSite %v, got %v", strSameSite(wantCookie.SameSite), samesite)
	}
	body, err := hdr.Body()
	if err != nil {
		t.Error(err)
	}
	if string(body) != wantMessage {
		t.Errorf("want body message %q, got %q", wantMessage, body)
	}
	cookieStr := string(c.AppendKeyValues(nil))
	if wantCookie.String() != cookieStr {
		t.Errorf("want full cookie representation\n%qgot:\n%q", wantCookie.String(), cookieStr)
	}
	data, _ := hdr.AppendRequest(nil)
	fmt.Printf("%s", data)
}

func BenchmarkParseBytes(b *testing.B) {
	b.StopTimer()
	const (
		wantMethod  = "GET"
		wantURI     = "/data/set"
		wantMessage = "hello world!"
		asRequest   = false
	)
	req, _ := http.NewRequest(wantMethod, wantURI, strings.NewReader(wantMessage))
	var rawBuf bytes.Buffer
	req.Write(&rawBuf)
	data := rawBuf.Bytes()

	// hdr is declared outside the loop so that ParseBytes can reuse the
	// backing arrays on Reset (headers slice and data buffer) without
	// allocating on every iteration. Declaring it inside the loop causes
	// two allocs per iteration: one for the headers slice (make in reset)
	// and one for the data buffer (append in readFromBytes).
	var hdr HeaderV1
	b.StartTimer()

	for b.Loop() {
		err := hdr.ParseBytes(asRequest, data)
		if err != nil {
			b.Fatal(err)
		}
		_, err = hdr.Body()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func strSameSite(mode http.SameSite) string {
	switch mode {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteDefaultMode:
		return ""
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		panic("invalid same site")
	}
}

func TestHeaderRequestPath(t *testing.T) {
	for _, test := range []struct {
		uri  string
		want string
	}{
		{uri: "/", want: "/"},
		{uri: "/search?q=go", want: "/search"},
		{uri: "/search?", want: "/search"},
		{uri: "/a/b/c?x=1&y=2", want: "/a/b/c"},
		{uri: "/?q=go", want: "/"},
	} {
		var h HeaderV1
		err := h.ParseBytes(false, []byte("GET "+test.uri+" HTTP/1.1\r\nHost: h\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(h.RequestPath()); got != test.want {
			t.Errorf("uri %q: want path %q, got %q", test.uri, test.want, got)
		}
	}
}

func TestHeaderContentLength(t *testing.T) {
	for _, test := range []struct {
		field   string // Extra header lines, empty for an absent field.
		want    int64
		wantErr error
	}{
		{field: "Content-Length: 0", want: 0},
		{field: "Content-Length: 12", want: 12},
		{field: "Content-Length:  12 ", want: 12}, // OWS around the value, RFC 9110 5.6.3.
		{field: "Content-Length: 9223372036854775807", want: 9223372036854775807},
		{field: ""}, // Absent field is no body and no error, RFC 9112 6.3.
		{field: "Content-Length:", wantErr: errBadContentLength},     // Present but empty.
		{field: "Content-Length: -1", wantErr: errBadContentLength},  // Digits only, RFC 9112 6.2.
		{field: "Content-Length: +5", wantErr: errBadContentLength},  // Digits only, RFC 9112 6.2.
		{field: "Content-Length: -0", wantErr: errBadContentLength},  // Digits only, RFC 9112 6.2.
		{field: "Content-Length: 1 2", wantErr: errBadContentLength}, // Not a list.
		{field: "Content-Length: 9223372036854775808", wantErr: errBadContentLength},
		{field: "Content-Length: 3\r\ncontent-length:  3 ", wantErr: errBadContentLength}, // Identical duplicates may be kept, RFC 9110 8.6, we reject.
		{field: "Content-Length: 3\r\nContent-Length: 5", wantErr: errBadContentLength},   // Differing duplicates, RFC 9112 6.3. Previously first was used.
		{field: "Content-Length: 3\r\nContent-Length: x", wantErr: errBadContentLength},
		{field: "content-length: 5", want: 5}, // Field names are case-insensitive, RFC 9110 5.1.
		{field: "content-length: 7\r\nContent-Length: 5", wantErr: errBadContentLength},
	} {
		var h HeaderV1
		raw := "POST / HTTP/1.1\r\nHost: h\r\n"
		if test.field != "" {
			raw += test.field + "\r\n"
		}
		if err := h.ParseBytes(false, []byte(raw+"\r\n")); err != nil {
			t.Fatal(err)
		}
		got, present, err := h.ContentLength()
		if err != test.wantErr {
			t.Errorf("%q: want error %v, got %v", test.field, test.wantErr, err)
		} else if err == nil && got != test.want {
			t.Errorf("%q: want %d, got %d", test.field, test.want, got)
		}
		key, _, _ := strings.Cut(test.field, ":")
		if strings.EqualFold(key, headerContentLength) != present {
			t.Error("unexpected 'present'", test.field)
		}
	}
}

func TestNextQueryPair(t *testing.T) {
	for _, test := range []struct {
		uri  string
		want string // "key=value" pairs joined by '|'; nil value shown as "key".
	}{
		{uri: "/", want: ""},
		{uri: "/x?", want: ""},
		{uri: "/x?q=go", want: "q=go"},
		{uri: "/x?q=go&n=1", want: "q=go|n=1"},
		{uri: "/x?debug&q=go", want: "debug|q=go"},   // No '=' yields a nil value.
		{uri: "/x?q=", want: "q="},                   // Empty but present value.
		{uri: "/x?&&q=go&", want: "q=go"},            // Empty sequences skipped.
		{uri: "/x?=v", want: "=v"},                   // Empty name is kept.
		{uri: "/x?a=1&a=2", want: "a=1|a=2"},         // Duplicates all yielded.
		{uri: "/x?a%20b=c%20d", want: "a%20b=c%20d"}, // Raw, undecoded.
		{uri: "/x?a=b=c", want: "a=b=c"},             // Only first '=' splits.
	} {
		var h HeaderV1
		err := h.ParseBytes(false, []byte("GET "+test.uri+" HTTP/1.1\r\nHost: h\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		rawkey, rawval, rest := NextQueryPair(h.RequestQuery())
		for rawkey != nil {
			if len(got) > 0 {
				got = append(got, '|')
			}
			got = append(got, rawkey...)
			if rawval != nil {
				got = append(got, '=')
				got = append(got, rawval...)
			}
			rawkey, rawval, rest = NextQueryPair(rest)
		}
		if string(got) != test.want {
			t.Errorf("uri %q: want %q, got %q", test.uri, test.want, got)
		}
	}
}

// A nil key ends iteration, and stopping early is just not looping again.
func TestNextQueryPairEnd(t *testing.T) {
	rawkey, rawval, rest := NextQueryPair([]byte("a=1&b=2"))
	if string(rawkey) != "a" || string(rawval) != "1" || string(rest) != "b=2" {
		t.Fatalf("want a=1 with rest b=2, got %q=%q rest %q", rawkey, rawval, rest)
	}
	rawkey, _, rest = NextQueryPair(rest)
	if string(rawkey) != "b" || len(rest) != 0 {
		t.Fatalf("want b with empty rest, got %q rest %q", rawkey, rest)
	}
	if rawkey, _, _ = NextQueryPair(rest); rawkey != nil {
		t.Fatalf("want nil key at end of query, got %q", rawkey)
	}
	// Trailing separators yield no pair rather than an empty one.
	if rawkey, _, _ = NextQueryPair([]byte("&&")); rawkey != nil {
		t.Fatalf("want nil key for empty sequences, got %q", rawkey)
	}
}

func TestHeaderNormalizeKey(t *testing.T) {
	var tests = []struct {
		key      string
		wantnorm string
	}{
		{key: "", wantnorm: ""},
		{key: "a-a-a", wantnorm: "A-A-A"},
		{key: "a-a-a-", wantnorm: "A-A-A-"},
		{key: "-", wantnorm: "-"},
		{key: "CONTENT", wantnorm: "Content"},
		{key: "cONTENT", wantnorm: "Content"},
		{key: "Content-Length", wantnorm: "Content-Length"},
		{key: "Content-length", wantnorm: "Content-Length"},
		{key: "content-length", wantnorm: "Content-Length"},
		{key: "conTent-lENgth", wantnorm: "Content-Length"},
		{key: "conTent-lENgth-", wantnorm: "Content-Length-"},
	}
	for _, test := range tests {
		gotKey := []byte(test.key)
		modified := NormalizeHeaderKey(gotKey)
		if string(gotKey) != test.wantnorm {
			t.Errorf("mismatch want %q got %q", test.wantnorm, gotKey)
		}
		wantMod := string(gotKey) != test.key
		if wantMod != modified {
			t.Errorf("mismatch want mod=%v, got mod=%v", wantMod, modified)
		}
	}
}

func TestCopyNormalizedHeaderValue(t *testing.T) {
	var tests = []struct {
		value    string
		wantnorm string
	}{
		{value: "abc\r\n\tdef\r\n\tghi", wantnorm: "abc def ghi"},
		{value: "abc\r\n\tabc", wantnorm: "abc abc"},
		{value: "abc\n\tdef\n\tghi", wantnorm: "abc def ghi"},
		{value: "abc\n\tdef\n\tghi\n\t", wantnorm: "abc def ghi "},
		{value: "abc\n\tdef\n\tghi\r\n\t", wantnorm: "abc def ghi "},
		{value: "", wantnorm: ""},
		{value: "abc", wantnorm: "abc"},
	}
	dst := make([]byte, 256)
	for _, test := range tests {
		value := []byte(test.value)
		n, modified := CopyNormalizedHeaderValue(dst[:len(value)], value)
		got := dst[:n]
		if string(got) != test.wantnorm {
			t.Errorf("mismatch want %q got %q", test.wantnorm, got)
		}
		wantMod := string(got) != test.value
		if wantMod != modified {
			t.Errorf("mismatch want mod=%v, got mod=%v", wantMod, modified)
		}
	}
}

func TestCopyDecodedPercentURL(t *testing.T) {
	var tests = []struct {
		value       string
		plusAsSpace bool
		want        string
		wantErr     bool
	}{
		{value: "", want: ""},
		{value: "/plain/path", want: "/plain/path"},
		{value: "/a%20b", want: "/a b"},
		{value: "%41%42%43", want: "ABC"},
		{value: "%2f%2F", want: "//"}, // lower and upper case hex digits.
		{value: "%25", want: "%"},     // escaped percent must not re-trigger decoding.
		{value: "%2525", want: "%25"}, // decoded output is not re-scanned.
		{value: "a+b", want: "a+b"},   // plus is literal in path segments.
		{value: "a+b", plusAsSpace: true, want: "a b"},
		{value: "%20+%20", plusAsSpace: true, want: "   "},
		{value: "/x?q=%E2%82%AC", want: "/x?q=\xe2\x82\xac"}, // multi-byte UTF-8 sequence.
		// Malformed escapes must error, never pass through silently.
		{value: "%zz", want: "", wantErr: true},
		{value: "ok%4", want: "ok", wantErr: true}, // truncated escape at end.
		{value: "ok%", want: "ok", wantErr: true},  // bare percent at end.
		{value: "a%2gb", want: "a", wantErr: true}, // second digit not hex.
		{value: "a%g2b", want: "a", wantErr: true}, // first digit not hex.
	}
	dst := make([]byte, 256)
	for _, test := range tests {
		value := []byte(test.value)
		n, err := CopyDecodedPercentURL(dst[:len(value)], value, test.plusAsSpace)
		if test.wantErr && err == nil {
			t.Errorf("%q: want error, got nil", test.value)
		} else if !test.wantErr && err != nil {
			t.Errorf("%q: unexpected error %s", test.value, err)
		}
		if got := string(dst[:n]); got != test.want {
			t.Errorf("%q: want %q got %q", test.value, test.want, got)
		}
		// n<len(value) implies percent-escapes were decoded. The converse does not
		// hold: '+'->' ' substitution preserves length.
		if !test.wantErr && n < len(test.value) && test.want == test.value {
			t.Errorf("%q: n=%d signals decoding but value unchanged", test.value, n)
		}
		if !test.wantErr && !test.plusAsSpace && test.want != test.value && n >= len(test.value) {
			t.Errorf("%q: n=%d does not signal decoding of %q", test.value, n, test.want)
		}
	}
}

// In-place decoding (dst aliasing value at offset 0) must yield the same result.
func TestCopyDecodedPercentURLInPlace(t *testing.T) {
	const value, want = "/a%20b%2Fc%25", "/a b/c%"
	buf := []byte(value)
	n, err := CopyDecodedPercentURL(buf, buf, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != want {
		t.Fatalf("want %q got %q", want, got)
	}
}

func TestHeaderSetOverwrite(t *testing.T) {
	var h HeaderV1
	h.Reset(nil, defaultKVCap)
	h.SetMethod("GET")
	h.SetRequestTarget("/")
	h.SetProtocol("HTTP/1.1")

	h.Set("Host", "first.example.com")
	h.Set("Host", "second.example.com")

	got := string(h.Get("Host"))
	if got != "second.example.com" {
		t.Errorf("want Host %q, got %q", "second.example.com", got)
	}
	req, err := h.AppendRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(req), "Host:"); n != 1 {
		t.Errorf("want 1 Host field in request, got %d:\n%s", n, req)
	}
}

func TestHeaderSetBytesEmptyValue(t *testing.T) {
	var h HeaderV1
	h.Reset(nil, defaultKVCap)
	h.SetBytes("X-Empty", nil)
	if got := h.Get("X-Empty"); len(got) != 0 {
		t.Errorf("want empty value, got %q", got)
	}
}

// buffer/offset past uint16 range silently corrupts or panics.
// A header block > 64KiB pushes a field's offset past 65535. tokint truncation
// makes Get return the wrong window (silent corruption) or panic on slice bounds.
func TestHeader_LargeBufferOverflow(t *testing.T) {
	const wantVal = "the-canary-value"
	// Pad with a big header so the canary field lands past offset 65535.
	pad := strings.Repeat("x", 70000)
	raw := "GET / HTTP/1.1\r\n" +
		"X-Pad: " + pad + "\r\n" +
		"X-Canary: " + wantVal + "\r\n" +
		"\r\n"

	var h HeaderV1
	err := h.ParseBytes(false, []byte(raw))
	if err != nil {
		// Clean rejection of the oversized header is the intended behavior:
		// no panic, no silent corruption.
		return
	}
	// If it did parse, the value must be correct (never a truncated-offset window).
	got := string(h.Get("X-Canary"))
	if got != wantVal {
		t.Fatalf("overflow corruption: want X-Canary %q, got %q", wantVal, got)
	}
}

// a complete but malformed header line with no colon must be a hard error,
// not ErrNeedMoreData (which makes a streaming parser wait forever).
func TestHeader_ColonlessLineIsHardError(t *testing.T) {
	raw := "GET / HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n"
	var h HeaderV1
	err := h.ParseBytes(false, []byte(raw))
	if err == nil {
		t.Fatal("want error on colonless header line, got nil")
	}
	if err == ErrNeedMoreData {
		t.Fatalf("colonless line reported as ErrNeedMoreData (parser would hang); want a hard error like errInvalidName")
	}
}

// Regression for a TCP split landing BEFORE the colon (no newline yet) must
// stay "need more data" and parse once the rest arrives. This is the case the
// Colonless fix must NOT turn into a hard error.
func TestHeader_SplitBeforeColonStillParses(t *testing.T) {
	const part1 = "GET / HTTP/1.1\r\nHost" // split mid-key, before colon+newline
	const part2 = ": example.com\r\n\r\n"

	var h HeaderV1
	h.Reset(nil, defaultKVCap)
	if err := h.ReadFromBytes([]byte(part1)); err != nil {
		t.Fatal(err)
	}
	needMore, err := h.TryParse(false)
	if err != nil && err != ErrNeedMoreData {
		t.Fatalf("split before colon: want ErrNeedMoreData/nil, got %v", err)
	}
	if !needMore {
		t.Fatal("want needMoreData=true after partial input")
	}

	if err := h.ReadFromBytes([]byte(part2)); err != nil {
		t.Fatal(err)
	}
	needMore, err = h.TryParse(false)
	if err != nil {
		t.Fatalf("after full input: %v", err)
	}
	if needMore {
		t.Fatal("want needMoreData=false after full input")
	}
	if got := string(h.Get("Host")); got != "example.com" {
		t.Fatalf("want Host %q, got %q", "example.com", got)
	}
}

// appendHeader must reserve the +1 byte that mustAppendSlice consumes on an
// empty buffer. Force cap == len(key)+len(value) to defeat allocator rounding.
func TestHeader_AppendHeaderExactCapNoPanic(t *testing.T) {
	const key, value = "K", "V"
	buf := make([]byte, 0, len(key)+len(value)) // exact cap, no slack.
	var h HeaderV1
	h.Reset(buf, defaultKVCap)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("appendHeader panicked on exact-cap buffer: %v", r)
		}
	}()
	h.Add(key, value)
	if got := string(h.Get(key)); got != value {
		t.Fatalf("want %q, got %q", value, got)
	}
}

// Add/Set on a full buffer with growth disabled must drop gracefully (flag OOM),
// never panic. Panicking is unacceptable for this package.
func TestHeader_AddFullBufferNoPanic(t *testing.T) {
	buf := make([]byte, 0, 40) // Small cap; enough for Reset (len 0) but not the field below.
	var h HeaderV1
	h.Reset(buf, defaultKVCap)
	h.ConfigBufferGrowth(false)
	h.SetMethod("GET")
	h.SetRequestTarget("/")
	h.SetProtocol("HTTP/1.1")

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Add on full no-grow buffer panicked: %v", r)
		}
	}()
	h.Add("X-Very-Long-Header-Key", "a-value-that-cannot-possibly-fit-in-the-buffer")

	// Graceful drop: request marshalling reports OOM instead of emitting bad data.
	if _, err := h.AppendRequest(nil); err == nil {
		t.Fatal("want OOM error after dropped Add, got nil")
	}
}

func TestHeader_SetInt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value int64
		base  int
		want  string
	}{
		{"decimal", 1234, 10, "1234"},
		{"zero", 0, 10, "0"},
		{"negative", -42, 10, "-42"},
		{"maxint64", 9223372036854775807, 10, "9223372036854775807"},
		{"minint64", -9223372036854775808, 10, "-9223372036854775808"},
		{"hex", 255, 16, "ff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h HeaderV1
			h.Reset(nil, defaultKVCap)
			h.SetInt("Content-Length", tc.value, tc.base)
			if got := string(h.Get("Content-Length")); got != tc.want {
				t.Fatalf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// SetInt on an existing key must reuse the slot in place (single field, latest value).
func TestHeader_SetIntOverwrite(t *testing.T) {
	var h HeaderV1
	h.Reset(nil, defaultKVCap)
	h.SetMethod("GET")
	h.SetRequestTarget("/")
	h.SetProtocol("HTTP/1.1")

	h.SetInt("Content-Length", 100, 10)
	h.SetInt("Content-Length", 5, 10) // shorter, must fit in old slot.

	if got := string(h.Get("Content-Length")); got != "5" {
		t.Fatalf("want Content-Length %q, got %q", "5", got)
	}
	req, err := h.AppendRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(req), "Content-Length:"); n != 1 {
		t.Errorf("want 1 Content-Length field, got %d:\n%s", n, req)
	}
}

// SetInt must not heap-allocate: it must format directly into the header buffer.
func TestHeader_SetIntNoAlloc(t *testing.T) {
	buf := make([]byte, 0, 256)
	var h HeaderV1
	h.Reset(buf, defaultKVCap)
	h.ConfigBufferGrowth(false)
	h.Add("Content-Length", "0000000000000000000000") // pre-size a reusable slot.
	allocs := testing.AllocsPerRun(100, func() {
		h.SetInt("Content-Length", 1234567890, 10)
	})
	if allocs != 0 {
		t.Fatalf("SetInt allocated %v times, want 0", allocs)
	}
	if got := string(h.Get("Content-Length")); got != "1234567890" {
		t.Fatalf("want %q, got %q", "1234567890", got)
	}
}

// A browser sends upwards of twenty header fields and an API client with a few
// custom fields is not far behind. The field table must be sized from the
// buffer the caller handed over, not fixed at a count that a real request
// exceeds.
func TestHeader_FieldTableSizedFromBuffer(t *testing.T) {
	const wantVal = "the-canary-value"
	var raw strings.Builder
	raw.WriteString("GET / HTTP/1.1\r\nHost: lneto.test\r\n")
	for i := range 40 {
		raw.WriteString("X-Field-")
		raw.WriteString(strconv.Itoa(i))
		raw.WriteString(": value-of-a-realistic-length-here\r\n")
	}
	raw.WriteString("X-Canary: " + wantVal + "\r\n\r\n")

	var h HeaderV1
	h.Reset(make([]byte, 0, 8192), defaultKVCap) // Room for the block with plenty to spare.
	err := h.ParseBytes(false, []byte(raw.String()))
	if err != nil {
		t.Fatalf("parsing a 42 field request into an 8kB buffer: %s", err)
	}
	if got := string(h.Get("X-Canary")); got != wantVal {
		t.Fatalf("want X-Canary %q, got %q", wantVal, got)
	}
}

// A buffer too small for the fields it is handed must be refused with an error
// the caller can act on, so a server answers 431 instead of dropping the peer.
func TestHeader_FieldTableFullIsReported(t *testing.T) {
	var raw strings.Builder
	raw.WriteString("GET / HTTP/1.1\r\n")
	for i := range 64 {
		// As short as a field gets.
		raw.WriteString("H")
		raw.WriteString(strconv.Itoa(i))
		raw.WriteString(":v\r\n")
	}
	raw.WriteString("\r\n")
	var h HeaderV1
	h.Reset(make([]byte, 0, 512), defaultKVCap)
	h.ConfigBufferGrowth(false)
	err := h.ParseBytes(false, []byte(raw.String()))
	if !errors.Is(err, ErrHeaderTooMany) {
		t.Fatalf("want ErrHeaderFieldsTooLarge, got %v", err)
	}
}

// EqualDecodedPercentURL must agree with CopyDecodedPercentURL on every input:
// same decoded bytes, and false wherever the copying decoder reports an error.
func TestEqualDecodedPercentURL(t *testing.T) {
	for _, value := range []string{
		"", "plain", "a+b", "a%20b", "%41%42", "100%25", "a%2Fb", "+", "%2b",
		"trailing%", "trailing%4", "%zz", "a%2", "%%", "a+b%20c", "%00",
	} {
		for _, plusAsSpace := range []bool{false, true} {
			dst := make([]byte, len(value))
			n, err := CopyDecodedPercentURL(dst, []byte(value), plusAsSpace)
			// The copying decoder is the reference: whatever it produces is what
			// an equal comparison must accept, and only that.
			want := ""
			if err == nil {
				want = string(dst[:n])
			}
			got := EqualDecodedPercentURL([]byte(value), want, plusAsSpace)
			if err != nil {
				if got {
					t.Errorf("%q plus=%v: malformed escape must not compare equal", value, plusAsSpace)
				}
				continue
			}
			if !got {
				t.Errorf("%q plus=%v: want equal to its own decoding %q", value, plusAsSpace, want)
			}
			if EqualDecodedPercentURL([]byte(value), want+"x", plusAsSpace) {
				t.Errorf("%q plus=%v: must not equal a longer want", value, plusAsSpace)
			}
			if want != "" && EqualDecodedPercentURL([]byte(value), want[:len(want)-1], plusAsSpace) {
				t.Errorf("%q plus=%v: must not equal a shorter want", value, plusAsSpace)
			}
		}
	}
}

// The comparison must not allocate: it is the reason a query lookup can return
// a view without scratch space.
func TestEqualDecodedPercentURLNoAlloc(t *testing.T) {
	value := []byte("a%20long%2Dish+key")
	allocs := testing.AllocsPerRun(100, func() {
		EqualDecodedPercentURL(value, "a long-ish key", true)
	})
	if allocs != 0 {
		t.Fatalf("EqualDecodedPercentURL allocated %v times, want 0", allocs)
	}
}

// A field holding CR, LF or NUL would start a new header line, so Set and Add drop it
// and marshalling fails instead of writing the header without it.
func TestHeader_SetRejectsLineBreaks(t *testing.T) {
	for _, field := range [][2]string{
		{"X-Test", "a\r\nInjected: yes"},
		{"X-Test", "a\nInjected: yes"},
		{"X-Test", "a\rb"},
		{"X-Test", "a\x00b"},
		{"X-Test\r\nInjected", "yes"},
	} {
		for _, add := range []bool{false, true} {
			var h HeaderV1
			h.Reset(make([]byte, 0, 256), 8)
			h.SetMethod("GET")
			h.SetRequestTarget("/")
			h.SetProtocol("HTTP/1.1")
			if add {
				h.Add(field[0], field[1])
			} else if h.Set(field[0], field[1]) {
				t.Errorf("Set(%q, %q) = true, want false", field[0], field[1])
			}
			if v := h.Get(field[0]); v != nil {
				t.Errorf("add=%v %q stored as %q", add, field, v)
			}
			if req, err := h.AppendRequest(nil); err == nil {
				t.Errorf("add=%v %q: AppendRequest wrote %q, want error", add, field, req)
			}
			h.SetStatus("200", "OK")
			if resp, err := h.AppendResponse(nil); err == nil {
				t.Errorf("add=%v %q: AppendResponse wrote %q, want error", add, field, resp)
			}
			// Reset clears the dropped field.
			h.Reset(nil, 8)
			h.SetMethod("GET")
			h.SetRequestTarget("/")
			h.SetProtocol("HTTP/1.1")
			if _, err := h.AppendRequest(nil); err != nil {
				t.Errorf("add=%v %q: AppendRequest after Reset: %v", add, field, err)
			}
		}
	}
}
