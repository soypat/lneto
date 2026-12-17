// package websocket implements the websocket protocol, RFC 6455.
package websocket

//go:generate stringer -type=Role,FrameType,StatusCode -linecomment -output stringers.go .

const (
	// MaxControlPayload is the maximum length of a control frame payload as per [section 5.5].
	//
	// [section 5.5]: https://tools.ietf.org/html/rfc6455#section-5.5.
	MaxControlPayload = 125
	maxCloseReason    = MaxControlPayload - 2 // minus 2 to include 16 bit status code.
	maxOpcode         = 0b1111
	MaxHeaderSize     = 14
	// MinBufferSize is the least memory to receive in and to send from: that of the largest control frame.
	MinBufferSize = 2 + sizeMaskKey + MaxControlPayload

	sizeMaskKey = 4
)

// Role is the side of the connection an endpoint is on, which decides who masks frames: clients do, servers do not.
type Role uint8

const (
	roleUndefined Role = iota // undefined
	RoleClient                // client
	RoleServer                // server
)

// Defines the interpretation of the "Payload data".  If an unknown
// opcode is received, the receiving endpoint MUST Fail the
// WebSocket Connection.
type FrameType uint8

// [Non-control frames].
//
// [Non-control frames]: https://tools.ietf.org/html/rfc6455#section-11.8.
const (
	FrameContinuation FrameType = iota // continuation
	FrameText                          // text
	FrameBinary                        // binary
	// 3 - 7 are reserved for further non-control frames.
)

// [Control frames].
//
// [Control frames]: https://tools.ietf.org/html/rfc6455#section-11.8
const (
	FrameClose FrameType = iota + 8 // connection close
	// A Ping control frame may serve either as a keepalive or as a means to verify that
	// the remote endpoint is still responsive.
	// An endpoint MAY send a Ping frame any time after the connection is
	// established and before the connection is closed.
	FramePing // ping
	// A Pong control frame sent in response to a Ping frame must have identical
	// "Application data" as found in the message body of the Ping frame
	// being replied to.
	FramePong // pong
	// 11 - 15 are reserved for further control frames.
)

// IsControl returns true if the frame is valid and is a control frame (ping, pong or close).
func (op FrameType) IsControl() bool { return op >= FrameClose && op <= FramePong }

// IsUTF8 returns true if the frame type is a websocket text frame.
func (ft FrameType) IsUTF8() bool { return ft == FrameText }

// StatusCode represents a [WebSocket status code].
//
// It is also the error of a connection ended because the peer broke the protocol: the status the peer was told.
//
// [WebSocket status code]: https://tools.ietf.org/html/rfc6455#section-7.4
type StatusCode uint16

// These are only the [status codes defined by the protocol].
//
// You can define custom codes in the 3000-4999 range.
// The 3000-3999 range is reserved for use by libraries, frameworks and applications.
// The 4000-4999 range is reserved for private use.
//
// [status codes defined by the protocol]: https://www.iana.org/assignments/websocket/websocket.xhtml#close-code-number
const (
	StatusNormalClosure   StatusCode = 1000 // normal closure
	StatusGoingAway       StatusCode = 1001 // going away
	StatusProtocolError   StatusCode = 1002 // protocol error
	StatusUnsupportedData StatusCode = 1003 // unsupported data
	// 1004 is reserved and so unexported.
	statusReserved StatusCode = 1004 // reserved

	// StatusNoStatusRcvd cannot be sent in a close message.
	// It is reserved for when a close message is received without
	// a status code.
	StatusNoStatusRcvd StatusCode = 1005 // no status received

	// StatusAbnormalClosure cannot be sent in a close message.
	// It is reserved for connections that end without one.
	StatusAbnormalClosure StatusCode = 1006 // abnormal closure

	StatusInvalidFramePayloadData StatusCode = 1007 // invalid frame payload data
	StatusPolicyViolation         StatusCode = 1008 // policy violation
	StatusMessageTooBig           StatusCode = 1009 // message too big
	StatusMandatoryExtension      StatusCode = 1010 // mandatory extension
	StatusInternalError           StatusCode = 1011 // internal error
	StatusServiceRestart          StatusCode = 1012 // service restart
	StatusTryAgainLater           StatusCode = 1013 // try again later :)
	StatusBadGateway              StatusCode = 1014 // bad gateway

	// StatusTLSHandshake cannot be sent in a close message.
	// It is reserved for a TLS handshake failure.
	StatusTLSHandshake StatusCode = 1015 // TLS handshake
)

// Error implements the error interface.
func (sc StatusCode) Error() string { return sc.String() }

// isSendable returns true for the codes a close message may carry, which are also the only ones to accept from the peer.
func (sc StatusCode) isSendable() bool {
	switch sc {
	case statusReserved, StatusNoStatusRcvd, StatusAbnormalClosure:
		return false
	}
	return sc >= StatusNormalClosure && sc < StatusTLSHandshake || sc >= 3000 && sc <= 4999
}
