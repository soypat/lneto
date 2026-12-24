// package rtp receives media sent over RTP, RFC 3550, and reports on its reception over RTCP.
//
// It knows no payload format and no transport. Media is rebuilt by the user's [Depacketizer], and packets come and
// go through [lneto.StackNode]s which run over UDP, within an RTSP connection or over nothing.
package rtp

import (
	"encoding/binary"

	"github.com/soypat/lneto"
)

const (
	// SizeHeader is the size of a RTP header without CSRCs nor extension.
	SizeHeader = 12
	// Version of RTP and RTCP.
	Version = 2

	sizeExtensionHeader = 4
)

// NewFrame returns a Frame with data set to buf, the whole packet: RTP carries no length.
// Call [Frame.ValidateSize] before using variable length parts to avoid panics.
func NewFrame(buf []byte) (Frame, error) {
	if len(buf) < SizeHeader {
		return Frame{}, lneto.ErrTruncatedFrame
	}
	return Frame{buf: buf}, nil
}

// Frame is a RTP packet. See [RFC3550] section 5.1.
//
// [RFC3550]: https://tools.ietf.org/html/rfc3550
type Frame struct {
	buf []byte
}

// RawData returns the slice the frame was created with.
func (frm Frame) RawData() []byte { return frm.buf }

// VersionFlags returns the first byte's fields. numCSRC is the number of contributing sources.
func (frm Frame) VersionFlags() (version uint8, padding, extension bool, numCSRC uint8) {
	b := frm.buf[0]
	return b >> 6, b&(1<<5) != 0, b&(1<<4) != 0, b & 0xf
}

// SetVersionFlags sets the first byte's fields. See [Frame.VersionFlags].
func (frm Frame) SetVersionFlags(version uint8, padding, extension bool, numCSRC uint8) {
	b := version<<6 | numCSRC&0xf
	if padding {
		b |= 1 << 5
	}
	if extension {
		b |= 1 << 4
	}
	frm.buf[0] = b
}

// MarkerPayloadType returns the marker, whose meaning is the payload format's, and the 7 bit payload type.
func (frm Frame) MarkerPayloadType() (marker bool, payloadType uint8) {
	return frm.buf[1]&0x80 != 0, frm.buf[1] & 0x7f
}

// SetMarkerPayloadType sets the marker and payload type. See [Frame.MarkerPayloadType].
func (frm Frame) SetMarkerPayloadType(marker bool, payloadType uint8) {
	b := payloadType & 0x7f
	if marker {
		b |= 0x80
	}
	frm.buf[1] = b
}

// SequenceNumber increments by one for each packet sent.
func (frm Frame) SequenceNumber() uint16 { return binary.BigEndian.Uint16(frm.buf[2:4]) }

// SetSequenceNumber sets the sequence number. See [Frame.SequenceNumber].
func (frm Frame) SetSequenceNumber(seq uint16) { binary.BigEndian.PutUint16(frm.buf[2:4], seq) }

// Timestamp is the sampling instant of the payload's first byte in ticks of the payload format's clock.
func (frm Frame) Timestamp() uint32 { return binary.BigEndian.Uint32(frm.buf[4:8]) }

// SetTimestamp sets the timestamp. See [Frame.Timestamp].
func (frm Frame) SetTimestamp(ts uint32) { binary.BigEndian.PutUint32(frm.buf[4:8], ts) }

// SSRC identifies the sender of the stream.
func (frm Frame) SSRC() uint32 { return binary.BigEndian.Uint32(frm.buf[8:12]) }

// SetSSRC sets the sender identifier. See [Frame.SSRC].
func (frm Frame) SetSSRC(ssrc uint32) { binary.BigEndian.PutUint32(frm.buf[8:12], ssrc) }

// HeaderLength returns the length of the header, CSRCs and extension included.
func (frm Frame) HeaderLength() int {
	_, _, extension, numCSRC := frm.VersionFlags()
	length := SizeHeader + 4*int(numCSRC)
	if extension {
		length += sizeExtensionHeader + 4*int(binary.BigEndian.Uint16(frm.buf[length+2:]))
	}
	return length
}

// paddingLength returns the length of the padding, whose last byte counts itself.
func (frm Frame) paddingLength() int {
	if _, padding, _, _ := frm.VersionFlags(); padding {
		return int(frm.buf[len(frm.buf)-1])
	}
	return 0
}

// Payload returns the media, without padding.
func (frm Frame) Payload() []byte {
	return frm.buf[frm.HeaderLength() : len(frm.buf)-frm.paddingLength()]
}

// ClearHeader zeros the fixed header.
func (frm Frame) ClearHeader() { clear(frm.buf[:SizeHeader]) }

// ValidateSize checks the version and that CSRCs, extension and padding fit the packet.
func (frm Frame) ValidateSize(v *lneto.Validator) {
	version, padding, extension, numCSRC := frm.VersionFlags()
	if version != Version {
		v.AddError(lneto.ErrInvalidField)
		return // Not RTP: other fields have no meaning.
	}
	length := SizeHeader + 4*int(numCSRC)
	if extension {
		length += sizeExtensionHeader
	}
	if length > len(frm.buf) {
		v.AddError(lneto.ErrInvalidLengthField)
		return
	}
	length = frm.HeaderLength()
	if length > len(frm.buf) {
		v.AddError(lneto.ErrInvalidLengthField)
		return
	}
	if pad := frm.paddingLength(); padding && (pad == 0 || pad > len(frm.buf)-length) {
		v.AddError(lneto.ErrInvalidLengthField)
	}
}

// StaticEncoding returns the encoding name and clock RFC 3551 6 assigns to a payload type, i.e. "JPEG" and 90000 for 26.
// Payload types 96 to 127 are described by the session, as any other may be.
func StaticEncoding(payloadType uint8) (encoding string, clockRate uint32, ok bool) {
	switch payloadType {
	case 0:
		return "PCMU", 8000, true
	case 3:
		return "GSM", 8000, true
	case 4:
		return "G723", 8000, true
	case 5:
		return "DVI4", 8000, true
	case 6:
		return "DVI4", 16000, true
	case 7:
		return "LPC", 8000, true
	case 8:
		return "PCMA", 8000, true
	case 9:
		return "G722", 8000, true
	case 10, 11: // Two and one channels.
		return "L16", 44100, true
	case 12:
		return "QCELP", 8000, true
	case 13:
		return "CN", 8000, true
	case 14:
		return "MPA", 90000, true
	case 15:
		return "G728", 8000, true
	case 16:
		return "DVI4", 11025, true
	case 17:
		return "DVI4", 22050, true
	case 18:
		return "G729", 8000, true
	case 25:
		return "CelB", 90000, true
	case 26:
		return "JPEG", 90000, true
	case 28:
		return "nv", 90000, true
	case 31:
		return "H261", 90000, true
	case 32:
		return "MPV", 90000, true
	case 33:
		return "MP2T", 90000, true
	case 34:
		return "H263", 90000, true
	}
	return "", 0, false
}
