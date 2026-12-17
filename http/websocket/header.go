package websocket

import (
	"encoding/binary"
	"math"
	"math/bits"
	"strconv"

	"github.com/soypat/lneto"
)

// Header represents a [WebSocket frame header]. A header can occupy
// 2 to 14 bytes on the wire depending on payload size and if content is masked.
// It is a plain value which references no buffer.
//
//	0                   1                   2                   3
//	0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-------+-+-------------+-------------------------------+
//	|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
//	|I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
//	|N|V|V|V|       |S|             |   (if payload len==126/127)   |
//	| |1|2|3|       |K|             |                               |
//	+-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
//	|     Extended payload length continued, if payload len == 127  |
//	+ - - - - - - - - - - - - - - - +-------------------------------+
//	|                               |Masking-key, if MASK set to 1  |
//	+-------------------------------+-------------------------------+
//	| Masking-key (continued)       |          Payload Data         |
//	+-------------------------------- - - - - - - - - - - - - - - - +
//	:                     Payload Data continued ...                :
//	+ - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +
//	|                     Payload Data continued ...                |
//	+---------------------------------------------------------------+
//
// [WebSocket frame header]: https://tools.ietf.org/html/rfc6455#section-5.2.
type Header struct {
	// The length of the "Payload data", in bytes: if 0-125, that is the
	// payload length.  If 126, the following 2 bytes interpreted as a
	// 16-bit unsigned integer are the payload length.  If 127, the
	// following 8 bytes interpreted as a 64-bit unsigned integer (the
	// most significant bit MUST be 0) are the payload length.
	PayloadLength uint64
	// All frames sent from the client to the server are masked by a
	// 32-bit value that is contained within the frame.  This field is
	// present if the mask bit is set to 1 and is absent if the mask bit
	// is set to 0.  See Section 5.3 for further information on client-
	// to-server masking.
	MaskKey uint32 // A mask key of zero has no effect in XOR operations, but is on the wire all the same if Masked.

	// Defines whether the "Payload data" is masked.  If set to 1, a
	// masking key is present in masking-key, and this is used to unmask
	// the "Payload data" as per Section 5.3.  All frames sent from
	// client to server have this bit set to 1.
	Masked bool
	// Fin is true if the FIN bit in the frame header is set. Always should be set for control frames.
	Fin bool
	// Rsv holds the three frame header reserved bits, the first being the most significant. Used for extensions.
	Rsv uint8
	// Type is the header's operation code as per [section 11].
	//
	// [section 11]: https://tools.ietf.org/html/rfc6455#section-11.8.
	Type FrameType
}

// Defines the interpretation of the "Payload data".  If an unknown
// opcode is received, the receiving endpoint MUST Fail the
// WebSocket Connection.
type FrameType uint8

// IsControl returns true if the frame is valid and is a control frame (ping, pong or close).
func (op FrameType) IsControl() bool { return op >= FrameClose && op <= FramePong }

// String returns a human readable representation of the Frame header in the following format:
//
//	Frame:<frame type> (payload=<payload length decimal>) FIN:<true|false> <RSV if set>
func (h Header) String() string {
	b := make([]byte, 0, 64)
	b = append(b, "Frame:"...)
	b = append(b, h.Type.String()...)
	b = append(b, " (payload="...)
	b = strconv.AppendUint(b, h.PayloadLength, 10)
	b = append(b, ") FIN:"...)
	b = strconv.AppendBool(b, h.Fin)
	if h.Rsv != 0 {
		b = append(b, "  RSV:"...)
		b = strconv.AppendBool(b, h.Rsv&0b100 != 0)
		b = append(b, '|')
		b = strconv.AppendBool(b, h.Rsv&0b010 != 0)
		b = append(b, '|')
		b = strconv.AppendBool(b, h.Rsv&0b001 != 0)
	}
	return string(b)
}

// ParseHeader decodes the header at the start of b, n bytes long. It assumes the first byte corresponds
// to the header's first byte. Errors:
//   - [lneto.ErrTruncatedFrame] if b does not hold the header whole.
//   - [lneto.ErrInvalidField] for reserved frame types and fragmented control frames.
//   - [lneto.ErrInvalidLengthField] for a payload length encoded wrong or too large for a control frame.
func ParseHeader(b []byte) (h Header, n int, err error) {
	if len(b) < 2 {
		return Header{}, 0, lneto.ErrTruncatedFrame
	}
	h = Header{
		Type:   FrameType(b[0] & maxOpcode),
		Rsv:    b[0] >> 4 & 0b111,
		Fin:    b[0]&(1<<7) != 0,
		Masked: b[1]&(1<<7) != 0,
	}
	isCtl := h.Type.IsControl()
	if !isCtl && h.Type > FrameBinary || isCtl && !h.Fin {
		return Header{}, 0, lneto.ErrInvalidField
	}
	h.PayloadLength, n, err = parsePayloadLength(b[1:])
	if err != nil {
		return Header{}, 0, err
	} else if isCtl && h.PayloadLength > MaxControlPayload {
		return Header{}, 0, lneto.ErrInvalidLengthField
	}
	n++ //add first byte
	if h.Masked {
		if len(b) < n+sizeMaskKey {
			return Header{}, 0, lneto.ErrTruncatedFrame
		}
		h.MaskKey = binary.BigEndian.Uint32(b[n:])
		n += sizeMaskKey
	}
	return h, n, nil
}

// parsePayloadLength needs buf to be of length 1 at least. n is the length of the encoded payload length.
func parsePayloadLength(buf []byte) (v uint64, n int, err error) {
	least := uint64(0)
	switch first := buf[0] &^ (1 << 7); first { // Exclude mask bit from payload.
	case 126:
		if len(buf) < 3 {
			return 0, 0, lneto.ErrTruncatedFrame
		}
		v, n, least = uint64(binary.BigEndian.Uint16(buf[1:3])), 3, 126
	case 127:
		if len(buf) < 9 {
			return 0, 0, lneto.ErrTruncatedFrame
		}
		v, n, least = binary.BigEndian.Uint64(buf[1:9]), 9, math.MaxUint16+1
	default:
		v, n = uint64(first), 1
	}
	if v < least || v > math.MaxInt64 {
		// Payload length protocol violation: minimal number of bytes MUST be used to encode the length.
		return 0, 0, lneto.ErrInvalidLengthField
	}
	return v, n, nil
}

// Size returns the length of the header once encoded.
func (h Header) Size() (hSize int) {
	maskSize := 0
	if h.Masked {
		maskSize = sizeMaskKey
	}
	switch {
	case h.PayloadLength < 126:
		// Smallest case, 2 byte header for application message under 126 bytes.
		hSize = 2 + maskSize
	case h.PayloadLength <= math.MaxUint16:
		// 2 bytes same as last case + 16bit payload length
		hSize = (2 + 2) + maskSize
	default:
		hSize = (2 + 8) + maskSize
	}
	return hSize
}

// Put encodes the header into the start of the byte slice.
// It does not encode a payload.
func (h Header) Put(b []byte) (int, error) {
	hsize := h.Size()
	if len(b) < hsize {
		return 0, lneto.ErrShortBuffer
	} else if h.PayloadLength > math.MaxInt64 {
		return 0, lneto.ErrInvalidLengthField
	} else if h.Type > maxOpcode || h.Rsv > 0b111 {
		return 0, lneto.ErrInvalidField
	}
	b[0] = b2u8(h.Fin)<<7 | h.Rsv<<4 | byte(h.Type)
	n := h.putPayloadLength(b[1:]) + 1
	if h.Masked {
		binary.BigEndian.PutUint32(b[n:], h.MaskKey)
		n += sizeMaskKey
	}
	// TODO(soypat): Remove once tests cover all cases.
	if hsize != n {
		panic("bug in Header.Put")
	}
	return n, nil
}

// putPayloadLength needs buf to be of length 9 for the largest payloads.
func (h Header) putPayloadLength(buf []byte) (n int) {
	mask := b2u8(h.Masked) << 7
	pl := h.PayloadLength
	switch {
	case pl < 126:
		buf[0] = mask | byte(pl)
		n = 1
	case pl <= math.MaxUint16:
		buf[0] = mask | 126
		binary.BigEndian.PutUint16(buf[1:3], uint16(pl))
		n = 3

	default:
		buf[0] = mask | 127
		binary.BigEndian.PutUint64(buf[1:9], pl)
		n = 9
	}
	return n
}

// b2u8 converts a bool to an uint8. true==1, false==0.
func b2u8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// maskWS applies the [WebSocket masking algorithm] to b in place, which both masks and unmasks.
// The key returned continues with the bytes that follow b.
//
// [WebSocket masking algorithm]: https://tools.ietf.org/html/rfc6455#section-5.3
func maskWS(key uint32, b []byte) uint32 {
	if key == 0 {
		return 0
	}
	for len(b) >= 4 {
		v := binary.BigEndian.Uint32(b)
		binary.BigEndian.PutUint32(b, v^key)
		b = b[4:]
	}

	if len(b) != 0 {
		// xor remaining bytes and shift mask.
		for i := range b {
			b[i] ^= byte(key >> 24)
			key = bits.RotateLeft32(key, 8)
		}
	}
	return key
}
