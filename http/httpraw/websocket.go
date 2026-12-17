package httpraw

import (
	"encoding/base64"
	"hash"
	"slices"
)

// On the Sec-WebSocket-Key header field, which the server uses to
// prove it received the handshake:
//
// For this header field, the server has to take the value (as present
// in the header field as sent by client, e.g., the base64-encoded [RFC4648] version minus
// any leading and trailing whitespace) and concatenate this with the
// Globally Unique Identifier (GUID, [RFC4122]) "258EAFA5-E914-47DA-
// 95CA-C5AB0DC85B11" in string form, which is unlikely to be used by
// network endpoints that do not understand the WebSocket Protocol.  A
// SHA-1 hash (160 bits) [FIPS.180-3], base64-encoded (see Section 4 of
// [RFC4648]), of this concatenation is then returned in the server's
// handshake.
var predefinedGUID = []byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

// AppendWebsocketAccept appends the Sec-WebSocket-Accept a server proves to have received a client's Sec-WebSocket-Key with.
// sha1 is a SHA-1 hash to compute it with, reset before use. No memory is allocated if dst has capacity for 48 bytes more.
func AppendWebsocketAccept(dst, key []byte, sha1 hash.Hash) []byte {
	const (
		sizeSHA1   = 20
		sizeAccept = 28 // SHA-1 in base64.
	)
	sha1.Reset()
	sha1.Write(key)
	sha1.Write(predefinedGUID)
	n := len(dst)
	dst = slices.Grow(dst, sizeAccept+sizeSHA1)
	sum := sha1.Sum(dst[n+sizeAccept : n+sizeAccept])
	if len(sum) != sizeSHA1 {
		panic("httpraw: hash is not SHA-1")
	}
	dst = dst[:n+sizeAccept]
	base64.StdEncoding.Encode(dst[n:], sum)
	return dst
}
