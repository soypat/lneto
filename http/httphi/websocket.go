package httphi

import (
	"bytes"
	"hash"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
	"github.com/soypat/lneto/internal"
)

// WebsocketConfig holds the optional settings of [Exchange.AcceptWebsocket], each off at its zero value.
type WebsocketConfig struct {
	// Subprotocol is the one to speak if the client offers it in its Sec-WebSocket-Protocol field, empty for none. Case sensitive.
	// Servers that speak several pick one per request.
	Subprotocol string
	// CheckOrigin returns true for the pages that may connect, by the request's Origin, i.e. "https://example.com", and Host fields.
	// They do so with the cookies of their visitor. If nil only pages of the same host may. Not called for requests
	// without Origin, which browsers do not make.
	CheckOrigin func(origin, host []byte) bool
}

// AcceptWebsocket answers a request to open a websocket connection and has conn be its server, over the connection of the exchange
// from then on. That must be a [websocket.Transport] and is left without deadlines. conn must be configured and not
// open: one that was closed needs [websocket.Conn.Reset]. Header fields staged before are sent along. sha1 is a SHA-1 hash,
// which HTTP/1.1 needs to answer with, not kept.
//
// conn is the caller's to close. Once the handler returns the exchange is free to serve others, so one that has another goroutine
// go on with conn holds up none.
//
// On error the request was answered, if possible, conn is not open and the exchange is left to close the connection. Errors:
//   - [lneto.ErrUnsupported] if the request is not for a websocket connection or the exchange's is no Transport.
//   - [lneto.ErrInvalidField] if the request breaks the protocol or has a body.
//   - [lneto.ErrConnRefused] if its origin is not allowed.
//   - [lneto.ErrBufferFull] if there is no memory for the response, which takes some 100 bytes.
//   - [lneto.ErrBadState] if the request was answered before or conn was open, in which case it is left so.
//   - [lneto.ErrInvalidConfig] if conn is not configured.
func (exch *Exchange) AcceptWebsocket(conn *websocket.Conn, sha1 hash.Hash, cfg WebsocketConfig) error {
	if exch.headerWritten {
		return lneto.ErrBadState
	}
	tr, isTransport := exch.rw.(websocket.Transport)
	key, err := exch.websocketKeyV1()
	status := StatusBadRequest
	switch {
	case err == lneto.ErrUnsupported:
		status = StatusUpgradeRequired
		exch.stageWebsocketUpgradeV1()
		exch.StageHeader("Sec-WebSocket-Version", websocketVersion)
	case err != nil:
	case !cfg.allowsOrigin(exch.RequestHeader("Origin"), exch.RequestHeader("Host")):
		status = StatusForbidden
		err = lneto.ErrConnRefused
	case exch.respRemains > 0:
		err = lneto.ErrInvalidField // Client did not wait for the response, RFC 6455 4.1.
	case !isTransport:
		status = StatusInternalServerError
		err = lneto.ErrUnsupported
	default:
		status = StatusInternalServerError
		err = conn.OpenServer(tr) // Before the client is told so.
	}
	if err != nil {
		exch.Respond(status, "", nil)
		return err
	}
	exch.stageWebsocketAcceptV1(key, sha1)
	exch.stageWebsocketUpgradeV1()
	if cfg.Subprotocol != "" && offersSubprotocol(&exch.reqHdr, cfg.Subprotocol) {
		exch.StageHeader("Sec-WebSocket-Protocol", cfg.Subprotocol)
	}
	_, err = exch.WriteHeader(StatusSwitchingProtocols)
	if err == nil {
		err = tr.SetDeadline(time.Time{})
	}
	if err != nil {
		conn.Reset()
		return err
	}
	exch.hijacked = true
	return nil
}

const websocketVersion = "13"

// websocketKeyV1 returns the Sec-WebSocket-Key of an HTTP/1.1 request, a view of it. See [Exchange.AcceptWebsocket] for errors.
func (exch *Exchange) websocketKeyV1() (key []byte, err error) {
	const sizeKey = 24 // 16 bytes in base64.
	hdr := &exch.reqHdr
	key = hdr.GetFold("Sec-WebSocket-Key")
	bodyLength, _, lengthErr := hdr.ContentLength()
	switch {
	case !hdr.HasToken("Upgrade", "websocket"), !hdr.HasToken("Connection", "Upgrade"), b2s(hdr.GetFold("Sec-WebSocket-Version")) != websocketVersion:
		return nil, lneto.ErrUnsupported
	case exch.RequestMethod() != MethGet, hdr.Flags().HasAny(httpraw.FlagNoHTTP11), len(key) != sizeKey,
		lengthErr != nil, bodyLength != 0, hdr.GetFold("Transfer-Encoding") != nil: // A body would be received as frames.
		return nil, lneto.ErrInvalidField
	}
	return key, nil
}

func (exch *Exchange) stageWebsocketUpgradeV1() {
	exch.StageHeader("Upgrade", "websocket")
	exch.StageHeader("Connection", "Upgrade")
}

// stageWebsocketAcceptV1 stages the field that proves key was received, computed in place.
func (exch *Exchange) stageWebsocketAcceptV1(key []byte, sha1 hash.Hash) {
	const (
		field = "Sec-WebSocket-Accept:"
		need  = len(field) + 48 // Less than the response takes with what is staged after.
	)
	off := int(exch.respHeaderOff) + int(exch.respHeaderLen)
	if len(exch.rawbuf)-off < need {
		exch.respErr = lneto.ErrBufferFull // Omit writing header back to prevent incomplete response.
		return
	}
	line := append(exch.rawbuf[off:off], field...)
	line = httpraw.AppendWebsocketAccept(line, key, sha1)
	line = append(line, '\r', '\n')
	exch.respHeaderLen += uint16(len(line))
}

// offersSubprotocol is [httpraw.HeaderV1.HasToken] with case, which the client is to find as it sent it.
func offersSubprotocol(hdr *httpraw.HeaderV1, subprotocol string) (offered bool) {
	hdr.ForEach(func(key, value []byte) bool {
		if !httpraw.EqualFoldASCII(b2s(key), "Sec-WebSocket-Protocol") {
			return true
		}
		for len(value) > 0 && !offered {
			item := value
			if comma := bytes.IndexByte(value, ','); comma >= 0 {
				item, value = value[:comma], value[comma+1:]
			} else {
				value = nil
			}
			offered = b2s(bytes.Trim(item, " \t")) == subprotocol
		}
		return !offered
	})
	return offered
}

func (cfg *WebsocketConfig) allowsOrigin(origin, host []byte) bool {
	if origin == nil {
		return true
	} else if cfg.CheckOrigin != nil {
		return cfg.CheckOrigin(origin, host)
	}
	// Origin is scheme "://" host [ ":" port ], RFC 6454 7.1, the port omitted in both fields if it is the scheme's.
	_, originHost, ok := bytes.Cut(origin, schemeSeparator)
	return ok && internal.BytesEqualFoldASCII(originHost, host)
}

// schemeSeparator is shared so as to never convert a literal per call.
var schemeSeparator = []byte("://")
