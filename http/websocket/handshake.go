package websocket

import (
	"encoding/base64"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

const (
	headerUpgrade    = "Upgrade"
	headerConnection = "Connection"
	headerKey        = "Sec-WebSocket-Key"
	headerAccept     = "Sec-WebSocket-Accept"
	headerVersion    = "Sec-WebSocket-Version"
	headerProtocol   = "Sec-WebSocket-Protocol"
	headerExtensions = "Sec-WebSocket-Extensions"

	protoWebsocket  = "websocket"
	protocolVersion = "13"

	sizeNonce = 16
	sizeKey   = 24 // Nonce in base64.
)

// StageRequest sets the fields of hdr that make it a request to open a websocket connection. The request target,
// Host and any other field are the caller's to set. nonce is random, different for each connection.
func StageRequest(hdr *httpraw.HeaderV1, nonce *[sizeNonce]byte) error {
	var key [sizeKey]byte
	base64.StdEncoding.Encode(key[:], nonce[:])
	hdr.SetMethod("GET")
	hdr.SetProtocol("HTTP/1.1")
	hdr.Set(headerUpgrade, protoWebsocket)
	hdr.Set(headerConnection, headerUpgrade)
	hdr.Set(headerVersion, protocolVersion)
	hdr.SetBytes(headerKey, key[:])
	if !internal.BytesEqual(hdr.Get(headerKey), key[:]) {
		return httpraw.ErrBufferExhausted // Last and largest of the fields: if it fits so did the rest.
	}
	return nil
}

// ValidateResponse returns nil if hdr is the response of a server that opened a websocket connection.
// acceptKey is what [httpraw.AppendWebsocketAccept] makes of the key sent. A Sec-WebSocket-Protocol is the caller's to check
// to be one it offered. Errors:
//   - [lneto.ErrConnRefused] if the server answered anything other than status 101.
//   - [lneto.ErrInvalidField] if it did not prove to have received the handshake.
//   - [lneto.ErrUnsupported] if it goes on with protocol extensions.
func ValidateResponse(hdr *httpraw.HeaderV1, acceptKey []byte) error {
	code, _ := hdr.Status()
	switch {
	case string(code) != "101":
		return lneto.ErrConnRefused
	case !hdr.HasToken(headerUpgrade, protoWebsocket), !hdr.HasToken(headerConnection, headerUpgrade), !internal.BytesEqual(hdr.GetFold(headerAccept), acceptKey):
		return lneto.ErrInvalidField
	case len(hdr.GetFold(headerExtensions)) > 0:
		return lneto.ErrUnsupported
	}
	return nil
}
