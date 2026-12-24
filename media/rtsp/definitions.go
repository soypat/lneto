// package rtsp controls media servers such as cameras over RTSP/1.0, RFC 2326.
//
// It knows no media, no authentication scheme and no transport: the user brings them as [Track], [Credential]
// and [Transport]. Media flows within the RTSP connection or over UDP as each Track picks.
package rtsp

import (
	"github.com/soypat/lneto"
)

//go:generate stringer -type=Method,StatusCode -linecomment -output stringers.go .

// Track is one of the streams of a presentation, i.e. the video of a camera. [rtp.Conn] is one.
// rtsp never looks in the packets it exchanges with it.
type Track interface {
	// StackNode exchanges media packets. LocalPort picks how they travel: within the RTSP connection if 0,
	// which then calls Demux and Encapsulate, else over UDP to that port with the node registered in a stack.
	lneto.StackNode
	// Control returns the node of the packets which control media, i.e. RTCP.
	Control() lneto.StackNode
	// Offer offers a SDP media section of the server's. The Track is bound to the one it accepts.
	// An error explains a section not accepted.
	Offer(section []byte) (accepted bool, err error)
}

// Credential proves the client to a server which challenges it, i.e. with the Digest scheme. lneto ships none.
type Credential interface {
	// Rank returns how strong the challenge is, a WWW-Authenticate value: remote and unvalidated. 0 if Authorize cannot answer it.
	// Of the challenges of a response the highest ranked is answered, the first one if equal.
	Rank(challenge []byte) int
	// Authorize writes the Authorization value of a request to dst and returns its length.
	// Returns [lneto.ErrShortBuffer] if it does not fit. Do not retain arguments.
	Authorize(dst, challenge []byte, method string, uri []byte) (n int, err error)
	// Overhead is the most Authorize writes beyond the length of challenge and uri.
	Overhead() int
}

// Method of a request.
type Method uint8

const (
	methodUndefined Method = iota // undefined
	// MethodOptions asks what the server can do, which keeps the session alive. RFC 2326 10.1.
	MethodOptions // OPTIONS
	// MethodDescribe asks for the description of the media. RFC 2326 10.2.
	MethodDescribe // DESCRIBE
	// MethodAnnounce updates the description of the media. RFC 2326 10.3.
	MethodAnnounce // ANNOUNCE
	// MethodSetup agrees on how a Track travels. RFC 2326 10.4.
	MethodSetup // SETUP
	// MethodPlay starts media. RFC 2326 10.5.
	MethodPlay // PLAY
	// MethodPause stops media until played again. RFC 2326 10.6.
	MethodPause // PAUSE
	// MethodTeardown ends the session. RFC 2326 10.7.
	MethodTeardown // TEARDOWN
	// MethodGetParameter keeps the session alive where OPTIONS does not. RFC 2326 10.8.
	MethodGetParameter // GET_PARAMETER
	// MethodSetParameter sets a parameter of the peer. RFC 2326 10.9.
	MethodSetParameter // SET_PARAMETER
	// MethodRedirect sends the client to another server. RFC 2326 10.10.
	MethodRedirect // REDIRECT
	// MethodRecord sends media to the server. RFC 2326 10.11.
	MethodRecord // RECORD
)

// MethodFromBytes returns the method b names, the zero value if none.
func MethodFromBytes(b []byte) Method {
	for m := MethodOptions; m <= MethodRecord; m++ {
		if b2s(b) == m.String() {
			return m
		}
	}
	return methodUndefined
}

// StatusCode is how a request went. RFC 2326 7.1.1.
// It is also the error of requests refused: those not 2xx.
type StatusCode uint16

// The whole list, since stringer makes a map of a sparser one.
const (
	StatusContinue                    StatusCode = 100 // Continue
	StatusOK                          StatusCode = 200 // OK
	StatusCreated                     StatusCode = 201 // Created
	StatusLowOnStorageSpace           StatusCode = 250 // Low on Storage Space
	StatusMultipleChoices             StatusCode = 300 // Multiple Choices
	StatusMovedPermanently            StatusCode = 301 // Moved Permanently
	StatusMovedTemporarily            StatusCode = 302 // Moved Temporarily
	StatusSeeOther                    StatusCode = 303 // See Other
	StatusNotModified                 StatusCode = 304 // Not Modified
	StatusUseProxy                    StatusCode = 305 // Use Proxy
	StatusBadRequest                  StatusCode = 400 // Bad Request
	StatusUnauthorized                StatusCode = 401 // Unauthorized
	StatusPaymentRequired             StatusCode = 402 // Payment Required
	StatusForbidden                   StatusCode = 403 // Forbidden
	StatusNotFound                    StatusCode = 404 // Not Found
	StatusMethodNotAllowed            StatusCode = 405 // Method Not Allowed
	StatusNotAcceptable               StatusCode = 406 // Not Acceptable
	StatusProxyAuthenticationRequired StatusCode = 407 // Proxy Authentication Required
	StatusRequestTimeout              StatusCode = 408 // Request Time-out
	StatusGone                        StatusCode = 410 // Gone
	StatusLengthRequired              StatusCode = 411 // Length Required
	StatusPreconditionFailed          StatusCode = 412 // Precondition Failed
	StatusRequestEntityTooLarge       StatusCode = 413 // Request Entity Too Large
	StatusRequestURITooLarge          StatusCode = 414 // Request-URI Too Large
	StatusUnsupportedMediaType        StatusCode = 415 // Unsupported Media Type
	StatusParameterNotUnderstood      StatusCode = 451 // Parameter Not Understood
	StatusConferenceNotFound          StatusCode = 452 // Conference Not Found
	StatusNotEnoughBandwidth          StatusCode = 453 // Not Enough Bandwidth
	StatusSessionNotFound             StatusCode = 454 // Session Not Found
	StatusMethodNotValidInState       StatusCode = 455 // Method Not Valid in This State
	StatusHeaderFieldNotValid         StatusCode = 456 // Header Field Not Valid for Resource
	StatusInvalidRange                StatusCode = 457 // Invalid Range
	StatusParameterReadOnly           StatusCode = 458 // Parameter Is Read-Only
	StatusAggregateNotAllowed         StatusCode = 459 // Aggregate Operation Not Allowed
	StatusOnlyAggregateAllowed        StatusCode = 460 // Only Aggregate Operation Allowed
	StatusUnsupportedTransport        StatusCode = 461 // Unsupported Transport
	StatusDestinationUnreachable      StatusCode = 462 // Destination Unreachable
	StatusInternalServerError         StatusCode = 500 // Internal Server Error
	StatusNotImplemented              StatusCode = 501 // Not Implemented
	StatusBadGateway                  StatusCode = 502 // Bad Gateway
	StatusServiceUnavailable          StatusCode = 503 // Service Unavailable
	StatusGatewayTimeout              StatusCode = 504 // Gateway Time-out
	StatusVersionNotSupported         StatusCode = 505 // RTSP Version not supported
	StatusOptionNotSupported          StatusCode = 551 // Option not supported
)

// Error implements error.
func (code StatusCode) Error() string { return code.String() }

// isSuccess returns true if the request was fulfilled.
func (code StatusCode) isSuccess() bool { return code/100 == 2 }
