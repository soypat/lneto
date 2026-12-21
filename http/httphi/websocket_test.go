package httphi

import (
	"crypto/sha1"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
)

// Opening handshake of the example in RFC 6455 1.3.
const (
	wsKey     = "dGhlIHNhbXBsZSBub25jZQ=="
	wsAccept  = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	wsRequest = "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
)

// wsConn is a connection that receives in and has a deadline set.
type wsConn struct {
	in          string
	out         []byte
	closed      bool
	hasDeadline bool
	writeErr    error
	deadlineErr error // Fails setting deadlines.
}

func newWSConn(request string) *wsConn { return &wsConn{in: request, hasDeadline: true} }

func (c *wsConn) Read(b []byte) (n int, err error) {
	if c.in == "" {
		return 0, io.EOF
	}
	n = copy(b, c.in)
	c.in = c.in[n:]
	return n, nil
}

func (c *wsConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.out = append(c.out, b...)
	return len(b), nil
}

func (c *wsConn) SetDeadline(t time.Time) error {
	c.hasDeadline = !t.IsZero()
	return c.deadlineErr
}

func (c *wsConn) Close() error                     { c.closed = true; return nil }
func (c *wsConn) SetReadDeadline(time.Time) error  { return nil }
func (c *wsConn) SetWriteDeadline(time.Time) error { return nil }

func newWebsocket(t testing.TB) *websocket.Conn {
	ws := new(websocket.Conn)
	if err := ws.Configure(make([]byte, 256), make([]byte, 256), websocket.Config{}); err != nil {
		t.Fatal(err)
	}
	return ws
}

// acceptWebsocket has an Exchange of size bytes, request included, serve conn with AcceptWebsocket after staging a Set-Cookie field.
func acceptWebsocket(size int, conn io.ReadWriteCloser, ws *websocket.Conn, cfg WebsocketConfig) (err error) {
	var exch Exchange
	exch.Configure(ExchangeConfig{RawBuf: make([]byte, size), RequestBufferLim: size - 2, NumHeaderKVCap: 16, NoRequestBufferGrowth: true})
	var mux MuxSlice
	mux.Handle("/", func(exch *Exchange) {
		exch.StageHeader("Set-Cookie", "a=b")
		err = exch.AcceptWebsocket(ws, sha1.New(), cfg)
	})
	exch.Acquire(conn)
	herr := Handle(&exch, &mux, nil)
	exch.Release()
	if herr != nil {
		return herr
	}
	return err
}

// checkWebsocketAccepted returns an error if response does not open a websocket connection or lacks the Set-Cookie field.
func checkWebsocketAccepted(response []byte) error {
	var hdr httpraw.HeaderV1
	if err := hdr.ParseBytes(true, response); err != nil {
		return err
	}
	code, _ := hdr.Status()
	if string(code) != "101" || !hdr.HasToken("Upgrade", "websocket") || !hdr.HasToken("Connection", "Upgrade") ||
		string(hdr.GetFold("Sec-WebSocket-Accept")) != wsAccept || string(hdr.Get("Set-Cookie")) != "a=b" {
		return errors.New("websocket not accepted")
	}
	return nil
}

func TestAcceptWebsocket(t *testing.T) {
	// replace returns the request with new instead of old.
	replace := func(old, new string) string {
		if !strings.Contains(wsRequest, old) {
			t.Fatal("nothing to replace", old)
		}
		return strings.Replace(wsRequest, old, new, 1)
	}
	// with returns the request with one more field.
	with := func(field string) string { return strings.TrimSuffix(wsRequest, "\r\n") + field + "\r\n\r\n" }
	evilOnly := WebsocketConfig{CheckOrigin: func(origin, host []byte) bool {
		return string(origin) == "http://evil.com" && string(host) == "server.example.com"
	}}
	chat := WebsocketConfig{Subprotocol: "chat"}
	for _, test := range []struct {
		name       string
		request    string
		cfg        WebsocketConfig
		wantStatus string
		wantField  string // Of the response.
		wantErr    error
	}{
		{name: "example", request: wsRequest, wantStatus: "101"},
		{name: "case and lists", request: replace("Upgrade: websocket\r\nConnection: Upgrade", "upgrade: h2c, WebSocket\r\nconnection: keep-alive, upgrade"), wantStatus: "101"},
		{name: "later protocol", request: replace("HTTP/1.1", "HTTP/1.2"), wantStatus: "101"},
		{name: "same origin", request: with("Origin: http://Server.example.com"), wantStatus: "101"},
		{name: "origin allowed", request: with("Origin: http://evil.com"), cfg: evilOnly, wantStatus: "101"},
		{name: "subprotocol", request: with("Sec-WebSocket-Protocol: superchat, chat"), cfg: chat, wantStatus: "101", wantField: "Sec-WebSocket-Protocol:chat"},
		{name: "subprotocol not offered", request: wsRequest, cfg: chat, wantStatus: "101"},
		{name: "subprotocol not supported", request: with("Sec-WebSocket-Protocol: superchat"), cfg: chat, wantStatus: "101"},
		// Answered chat, which the client did not offer: subprotocol names are case sensitive.
		{name: "subprotocol of other case", request: with("Sec-WebSocket-Protocol: Chat"), cfg: chat, wantStatus: "101"},
		{name: "subprotocol in later field", request: with("Sec-WebSocket-Protocol: Chat\r\nsec-websocket-protocol: a, chat"), cfg: chat, wantStatus: "101", wantField: "Sec-WebSocket-Protocol:chat"},
		{name: "subprotocol empty", request: with("Sec-WebSocket-Protocol: superchat,,chat"), wantStatus: "101"},
		{name: "empty body", request: with("Content-Length: 0"), wantStatus: "101"},
		{name: "extension ignored", request: with("Sec-WebSocket-Extensions: permessage-deflate"), wantStatus: "101"},

		{name: "other origin", request: with("Origin: http://evil.com"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "origin extends host", request: with("Origin: http://server.example.com.evil.com"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "origin of other port", request: with("Origin: http://server.example.com:8080"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "opaque origin", request: with("Origin: null"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "opaque origin, no host", request: strings.Replace(with("Origin: null"), "server.example.com", "", 1), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "empty origin", request: with("Origin:"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "origin without scheme", request: with("Origin: //server.example.com"), wantStatus: "403", wantErr: lneto.ErrConnRefused},
		{name: "origin not allowed", request: with("Origin: http://server.example.com"), cfg: evilOnly, wantStatus: "403", wantErr: lneto.ErrConnRefused},

		{name: "plain request", request: "GET / HTTP/1.1\r\nHost: a\r\n\r\n", wantStatus: "426", wantField: "Sec-WebSocket-Version:13", wantErr: lneto.ErrUnsupported},
		{name: "no upgrade", request: replace("Upgrade: websocket\r\n", ""), wantStatus: "426", wantField: "Upgrade:websocket", wantErr: lneto.ErrUnsupported},
		{name: "other upgrade", request: replace("Upgrade: websocket", "Upgrade: h2c"), wantStatus: "426", wantErr: lneto.ErrUnsupported},
		{name: "upgrade not of connection", request: replace("Connection: Upgrade", "Connection: close"), wantStatus: "426", wantErr: lneto.ErrUnsupported},
		{name: "other version", request: replace("Version: 13", "Version: 8"), wantStatus: "426", wantErr: lneto.ErrUnsupported},
		{name: "no version", request: replace("Sec-WebSocket-Version: 13\r\n", ""), wantStatus: "426", wantErr: lneto.ErrUnsupported},

		{name: "not a GET", request: replace("GET", "POST"), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "old protocol", request: replace("HTTP/1.1", "HTTP/1.0"), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "no key", request: replace("Sec-WebSocket-Key: "+wsKey+"\r\n", ""), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "short key", request: replace(wsKey, wsKey[4:]), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "data before response", request: wsRequest + "a", wantStatus: "400", wantErr: lneto.ErrInvalidField},
		// A body yet to arrive is refused as one that did. Were accepted, with the body then received as frames.
		{name: "body to follow", request: with("Content-Length: 7"), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "chunked body to follow", request: with("Transfer-Encoding: chunked"), wantStatus: "400", wantErr: lneto.ErrInvalidField},
		{name: "malformed length", request: with("Content-Length: x"), wantStatus: "400", wantErr: lneto.ErrInvalidField},
	} {
		conn := newWSConn(test.request)
		ws := newWebsocket(t)
		err := acceptWebsocket(1024, conn, ws, test.cfg)
		if err != test.wantErr {
			t.Errorf("%s: want error %v, got %v", test.name, test.wantErr, err)
			continue
		}
		accepted := err == nil
		if isOpen := ws.Err() != lneto.ErrBadState; isOpen != accepted || conn.closed == accepted || conn.hasDeadline == accepted {
			t.Errorf("%s: websocket open=%v, connection closed=%v, deadline=%v", test.name, isOpen, conn.closed, conn.hasDeadline)
		}
		response := string(conn.out)
		if !strings.HasPrefix(response, "HTTP/1.1 "+test.wantStatus+" ") || !strings.Contains(response, "\r\n"+test.wantField) {
			t.Errorf("%s: want status %s with %q, got %q", test.name, test.wantStatus, test.wantField, response)
		} else if strings.Contains(response, "Sec-WebSocket-Protocol") != strings.Contains(test.wantField, "chat") {
			t.Errorf("%s: unexpected subprotocol in %q", test.name, response)
		}
		if accepted {
			if err = checkWebsocketAccepted(conn.out); err != nil {
				t.Errorf("%s: %v by %q", test.name, err, response)
			}
		}
	}
}

// TestAcceptWebsocketMemory has the response sent whole if it fits in memory after the request and not at all otherwise.
func TestAcceptWebsocketMemory(t *testing.T) {
	conn := newWSConn(wsRequest)
	acceptWebsocket(1024, conn, newWebsocket(t), WebsocketConfig{})
	_, fields, _ := strings.Cut(string(conn.out), "\r\n") // Status line has memory of its own.
	enough := len(wsRequest) + len(fields)
	for size := len(wsRequest) + 2; size < enough+50; size++ {
		conn = newWSConn(wsRequest)
		ws := newWebsocket(t)
		err := acceptWebsocket(size, conn, ws, WebsocketConfig{})
		if size < enough {
			if err != lneto.ErrBufferFull || len(conn.out) != 0 || !conn.closed || ws.Err() != lneto.ErrBadState {
				t.Errorf("%d bytes of %d: want %v, got %v after response %q", size, enough, lneto.ErrBufferFull, err, conn.out)
			}
			continue
		}
		if err == nil {
			err = checkWebsocketAccepted(conn.out)
		}
		if err != nil {
			t.Errorf("%d bytes of %d: %v in response %q", size, enough, err, conn.out)
		}
	}
}

// TestAcceptWebsocketFails has connections and websocket.Conns that can not go on. The client is told if possible, never that
// its request was accepted.
func TestAcceptWebsocketFails(t *testing.T) {
	errConn := errors.New("connection failed")
	inUse := newWebsocket(t)
	client, server := net.Pipe()
	defer client.Close()
	if err := inUse.OpenServer(server); err != nil {
		t.Fatal(err)
	}
	go inUse.NextMessage() // Not to be waited for.
	for _, test := range []struct {
		name         string
		ws           *websocket.Conn // A new one if nil.
		noDeadlines  bool
		writeErr     error
		deadlineErr  error
		wantResponse string
		wantErr      error
	}{
		{name: "connection without deadlines", noDeadlines: true, wantResponse: "HTTP/1.1 500 ", wantErr: lneto.ErrUnsupported},
		{name: "websocket not configured", ws: new(websocket.Conn), wantResponse: "HTTP/1.1 500 ", wantErr: lneto.ErrInvalidConfig},
		{name: "websocket in use", ws: inUse, wantResponse: "HTTP/1.1 500 ", wantErr: lneto.ErrBadState},
		{name: "write fails", writeErr: errConn, wantErr: errConn},
		{name: "deadline fails", deadlineErr: errConn, wantResponse: "HTTP/1.1 101 ", wantErr: errConn},
	} {
		conn := newWSConn(wsRequest)
		conn.writeErr, conn.deadlineErr = test.writeErr, test.deadlineErr
		var rw io.ReadWriteCloser = conn
		if test.noDeadlines {
			rw = struct{ io.ReadWriteCloser }{conn}
		}
		ws := test.ws
		if ws == nil {
			ws = newWebsocket(t)
		}
		err := acceptWebsocket(1024, rw, ws, WebsocketConfig{})
		if err != test.wantErr || !conn.closed || !strings.HasPrefix(string(conn.out), test.wantResponse) {
			t.Errorf("%s: want error %v and response %q, got %v and %q, closed=%v", test.name, test.wantErr, test.wantResponse, err, conn.out, conn.closed)
		}
		if isOpen := ws.Err() != lneto.ErrBadState; isOpen != (ws == inUse) {
			t.Errorf("%s: websocket open=%v after", test.name, isOpen)
		}
	}
}

func TestAcceptWebsocketAllocs(t *testing.T) {
	hash := sha1.New()
	conn := wsConn{out: make([]byte, 0, 1024)}
	ws := newWebsocket(t)
	var mux MuxSlice
	var err error
	mux.Handle("/", func(exch *Exchange) { err = exch.AcceptWebsocket(ws, hash, WebsocketConfig{Subprotocol: "chat"}) })
	for _, test := range []struct {
		size    int
		wantErr error
	}{
		{size: 1024},
		{size: len(wsRequest) + 60, wantErr: lneto.ErrBufferFull}, // Fits Sec-WebSocket-Accept, not the memory to compute it.
	} {
		var exch Exchange
		exch.Configure(ExchangeConfig{RawBuf: make([]byte, test.size), RequestBufferLim: len(wsRequest), NumHeaderKVCap: 16, NoRequestBufferGrowth: true})
		allocs := testing.AllocsPerRun(100, func() {
			ws.Reset() // Reuse after a connection ended.
			conn.in, conn.out = wsRequest, conn.out[:0]
			if !exch.Acquire(&conn) || Handle(&exch, &mux, nil) != nil || err != test.wantErr {
				t.Fatalf("%d bytes: want error %v, got %v", test.size, test.wantErr, err)
			}
			exch.Release()
		})
		if allocs != 0 {
			t.Errorf("%d bytes: want no allocations, got %v", test.size, allocs)
		}
	}
}

// TestAcceptWebsocketAnswered has requests already answered not be accepted.
func TestAcceptWebsocketAnswered(t *testing.T) {
	for _, answer := range []func(exch *Exchange) error{
		func(exch *Exchange) error { return exch.Respond(StatusOK, "", nil) },
		func(exch *Exchange) error {
			return exch.AcceptWebsocket(newWebsocket(t), sha1.New(), WebsocketConfig{})
		},
	} {
		var exch Exchange
		exch.Configure(ExchangeConfig{RawBuf: make([]byte, 1024), RequestBufferLim: 512, NumHeaderKVCap: 16, NoRequestBufferGrowth: true})
		conn := newWSConn(wsRequest)
		var mux MuxSlice
		mux.Handle("/", func(exch *Exchange) {
			if err := answer(exch); err != nil {
				t.Error(err)
			}
			answered := len(conn.out)
			ws := newWebsocket(t)
			err := exch.AcceptWebsocket(ws, sha1.New(), WebsocketConfig{})
			if err != lneto.ErrBadState || ws.Err() != lneto.ErrBadState || len(conn.out) != answered {
				t.Errorf("want %v, got %v after %q", lneto.ErrBadState, err, conn.out)
			}
		})
		if !exch.Acquire(conn) {
			t.Fatal("exchange busy")
		}
		if err := Handle(&exch, &mux, nil); err != nil {
			t.Error(err)
		}
		exch.Release()
	}
}
