package rtp

import (
	"encoding/binary"
	"io"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ntp"
)

//go:generate stringer -type=ControlType -linecomment -output stringers.go .

// ControlType is the type of a RTCP packet, RFC 3550 12.1.
type ControlType uint8

const (
	// ControlSenderReport carries the sender's clock and what it sent.
	ControlSenderReport ControlType = iota + 200 // sender report
	// ControlReceiverReport carries only reception reports.
	ControlReceiverReport // receiver report
	// ControlSourceDescription names sources.
	ControlSourceDescription // source description
	// ControlBye tells sources left.
	ControlBye // bye
	// ControlApp is defined by the application.
	ControlApp // application defined
)

const (
	sizeControlHeader = 4
	// SizeReportBlock is the size of a [ReportBlock].
	SizeReportBlock = 24
	sizeSSRC        = 4
	sizeSenderInfo  = 20
)

// ControlFrame is a RTCP packet, as returned by [NextControl]. See RFC 3550 section 6.4.
type ControlFrame struct {
	buf []byte
}

// ValidateCompound checks every packet of b, a compound RTCP packet. [NextControl] does not fail on a valid one.
// Sender and receiver reports need not come first, RFC 5506.
func ValidateCompound(b []byte) error {
	if len(b) == 0 {
		return lneto.ErrTruncatedFrame
	}
	for {
		_, n, err := NextControl(b)
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		b = b[n:]
	}
}

// NextControl returns the first packet of a compound one and the bytes read to discard. io.EOF once none are left.
func NextControl(b []byte) (frm ControlFrame, n int, err error) {
	if len(b) == 0 {
		return ControlFrame{}, 0, io.EOF
	} else if len(b) < sizeControlHeader {
		return ControlFrame{}, 0, lneto.ErrTruncatedFrame
	} else if b[0]>>6 != Version {
		return ControlFrame{}, 0, lneto.ErrInvalidField
	}
	n = sizeControlHeader + 4*int(binary.BigEndian.Uint16(b[2:]))
	if n > len(b) {
		return ControlFrame{}, 0, lneto.ErrTruncatedFrame
	}
	frm = ControlFrame{buf: b[:n:n]}
	size := n // Without padding, whose last byte counts itself.
	if b[0]&(1<<5) != 0 {
		padding := int(b[n-1])
		if padding == 0 || padding%4 != 0 || padding > n-sizeControlHeader {
			return ControlFrame{}, 0, lneto.ErrInvalidLengthField
		}
		size -= padding
	}
	var minSize int
	switch frm.Type() {
	case ControlSenderReport:
		minSize = sizeControlHeader + sizeSSRC + sizeSenderInfo + SizeReportBlock*frm.Count()
	case ControlReceiverReport:
		minSize = sizeControlHeader + sizeSSRC + SizeReportBlock*frm.Count()
	case ControlBye:
		minSize = sizeControlHeader + sizeSSRC*frm.Count()
	}
	if size < minSize {
		return ControlFrame{}, 0, lneto.ErrInvalidLengthField
	}
	return frm, n, nil
}

// RawData returns the packet.
func (frm ControlFrame) RawData() []byte { return frm.buf }

// Type returns the packet type.
func (frm ControlFrame) Type() ControlType { return ControlType(frm.buf[1]) }

// Count returns the number of report blocks of a report, or of sources of a description or bye.
func (frm ControlFrame) Count() int { return int(frm.buf[0] & 0x1f) }

// SSRC returns the i'th source of a bye, for i less than [ControlFrame.Count], or a report's sender for 0.
func (frm ControlFrame) SSRC(i int) uint32 {
	return binary.BigEndian.Uint32(frm.buf[sizeControlHeader+sizeSSRC*i:])
}

// SenderTime returns a sender report's wall clock and the RTP timestamp of the same instant.
func (frm ControlFrame) SenderTime() (wall ntp.Timestamp, rtpTime uint32) {
	info := frm.buf[sizeControlHeader+sizeSSRC:]
	return ntp.TimestampFromUint64(binary.BigEndian.Uint64(info)), binary.BigEndian.Uint32(info[8:])
}

// ReportBlock returns the i'th block of a report, for i less than [ControlFrame.Count].
func (frm ControlFrame) ReportBlock(i int) ReportBlock {
	off := sizeControlHeader + sizeSSRC + SizeReportBlock*i
	if frm.Type() == ControlSenderReport {
		off += sizeSenderInfo
	}
	b := frm.buf[off : off+SizeReportBlock]
	lost := binary.BigEndian.Uint32(b[4:])
	return ReportBlock{
		SSRC:           binary.BigEndian.Uint32(b),
		FractionLost:   uint8(lost >> 24),
		CumulativeLost: int32(lost<<8) >> 8, // Extends the sign.
		HighestSeq:     binary.BigEndian.Uint32(b[8:]),
		Jitter:         binary.BigEndian.Uint32(b[12:]),
		LastSR:         binary.BigEndian.Uint32(b[16:]),
		DelaySinceSR:   binary.BigEndian.Uint32(b[20:]),
	}
}

// ReportBlock is what a receiver reports on one source, RFC 3550 6.4.1.
type ReportBlock struct {
	// SSRC of the source reported on.
	SSRC uint32
	// FractionLost since the last report, out of 256.
	FractionLost uint8
	// CumulativeLost is negative when duplicates outnumber losses. 24 bits on the wire, beyond which it is clamped.
	CumulativeLost int32
	// HighestSeq received, sequence number cycles in its upper 16 bits.
	HighestSeq uint32
	// Jitter between arrivals in timestamp units.
	Jitter uint32
	// LastSR is the middle 32 bits of the last sender report's wall clock, 0 if none.
	LastSR uint32
	// DelaySinceSR is the time since LastSR arrived in units of 1/65536 seconds.
	DelaySinceSR uint32
}

// put writes the block to dst of at least [SizeReportBlock] bytes.
func (rb *ReportBlock) put(dst []byte) {
	const maxLost = 1<<23 - 1
	lost := min(max(rb.CumulativeLost, -maxLost-1), maxLost)
	binary.BigEndian.PutUint32(dst, rb.SSRC)
	binary.BigEndian.PutUint32(dst[4:], uint32(rb.FractionLost)<<24|uint32(lost)&0xff_ffff)
	binary.BigEndian.PutUint32(dst[8:], rb.HighestSeq)
	binary.BigEndian.PutUint32(dst[12:], rb.Jitter)
	binary.BigEndian.PutUint32(dst[16:], rb.LastSR)
	binary.BigEndian.PutUint32(dst[20:], rb.DelaySinceSR)
}

// PutReceiverReport writes the compound packet a receiver reports with into dst: a receiver report by ssrc
// on one source, none if block is nil, and the source description naming ssrc cname, at most 255 bytes.
func PutReceiverReport(dst []byte, ssrc uint32, cname string, block *ReportBlock) (n int, err error) {
	const itemCNAME = 1
	if len(cname) > 255 {
		return 0, lneto.ErrInvalidField
	}
	report := sizeControlHeader + sizeSSRC
	count := uint8(0)
	if block != nil {
		report += SizeReportBlock
		count = 1
	}
	// Item type and length, name and at least one zero to end the list, padded to 32 bits.
	description := sizeControlHeader + sizeSSRC + (2+len(cname)+1+3)&^3
	n = report + description
	if n > len(dst) {
		return 0, lneto.ErrShortBuffer
	}
	putControlHeader(dst, ControlReceiverReport, count, report)
	binary.BigEndian.PutUint32(dst[sizeControlHeader:], ssrc)
	if block != nil {
		block.put(dst[sizeControlHeader+sizeSSRC:])
	}
	dst = dst[report:n]
	putControlHeader(dst, ControlSourceDescription, 1, description)
	binary.BigEndian.PutUint32(dst[sizeControlHeader:], ssrc)
	item := dst[sizeControlHeader+sizeSSRC:]
	item[0] = itemCNAME
	item[1] = uint8(len(cname))
	clear(item[2+copy(item[2:], cname):])
	return n, nil
}

// putControlHeader writes the header of a packet of size bytes, a multiple of 4.
func putControlHeader(dst []byte, typ ControlType, count uint8, size int) {
	dst[0] = Version<<6 | count
	dst[1] = uint8(typ)
	binary.BigEndian.PutUint16(dst[2:], uint16(size/4-1))
}
