// Package ncm encodes and decodes NTB16, the 16 bit transfer block of the USB
// CDC Network Control Model, which carries Ethernet frames over the bulk
// endpoints of a USB network function.
//
// The package has no USB or hardware dependency. The caller moves whole
// transfer blocks to and from the endpoints and hands the Ethernet frames to a
// stack, for example [github.com/soypat/lneto/x/xnet.StackAsync].
//
// A received block is checked whole before any frame in it is used:
//
//	blk, err := ncm.NewBlock(transfer)
//	if err != nil {
//		return err
//	}
//	var v lneto.Validator
//	blk.ValidateSize(&v)
//	if err = v.ErrPop(); err != nil {
//		return err
//	}
//	for i := range blk.NumDatagrams() {
//		stack.IngressEthernet(blk.Datagram(i))
//	}
//
// A block to send is built in place. The stack writes the frame behind the
// space of the header, so the frame is never copied:
//
//	n, err := stack.EgressEthernet(tx[ncm.SizeHeader:])
//	if err == nil && n > 0 {
//		total, _ := ncm.PutHeader(tx, n, seq)
//		send(tx[:total])
//	}
//
// See the [NCM specification], revision 1.0, section 3.
//
// [NCM specification]: https://www.usb.org/document-library/network-control-model-devices-specification-v10-and-errata-and-adopters-agreement
package ncm

import (
	"encoding/binary"

	"github.com/soypat/lneto"
)

const (
	sizeNTH       = 12 // NTH16, the block header.
	sizeNDPHeader = 8  // NDP16 up to its first datagram entry.
	sizeEntry     = 4  // Datagram index and length.
	sizeEthHeader = 14

	// Signatures as the little endian words they are on the wire.
	// A switch on the bytes converted to a string allocates under TinyGo.
	signatureNTH    = 0x484d434e // "NCMH"
	signatureNDP    = 0x304d434e // "NCM0"
	signatureNDPCRC = 0x314d434e // "NCM1", datagrams carry a CRC.

	// SizeHeader is the number of bytes [PutHeader] writes in front of the
	// Ethernet frame: NTH16, a NDP16 with one datagram and the terminator, and
	// 2 bytes of padding that put the payload of the frame, the data after its
	// Ethernet header, on a 4 byte boundary (section 3.3.4).
	SizeHeader = 30
)

// NewBlock returns a Block with data set to buf, which is one whole transfer.
// An error is returned if buf is too short to hold the headers of a block.
// Users should still call [Block.ValidateSize] before reading datagrams
// to avoid panics.
func NewBlock(buf []byte) (Block, error) {
	if len(buf) < sizeNTH+sizeNDPHeader+2*sizeEntry {
		return Block{buf: nil}, lneto.ErrTruncatedFrame
	}
	return Block{buf: buf}, nil
}

// Block encapsulates the raw data of a NTB16 and provides methods for
// validating it and retrieving the Ethernet frames it carries.
// It supports blocks with a single NDP16 and no CRC.
type Block struct {
	buf []byte
	// numDatagram is set by ValidateSize: the number of datagrams plus one,
	// or 0 for a block that did not pass.
	numDatagram int
}

// RawData returns the underlying slice with which the block was created.
func (blk Block) RawData() []byte { return blk.buf }

// Sequence returns the sequence number the sender gave the block.
func (blk Block) Sequence() uint16 { return binary.LittleEndian.Uint16(blk.buf[6:]) }

// BlockLength returns the block length field. Zero means the block is as long as the transfer.
func (blk Block) BlockLength() uint16 { return binary.LittleEndian.Uint16(blk.buf[8:]) }

// NDPIndex returns the offset of the NDP16, the table of datagrams.
func (blk Block) NDPIndex() uint16 { return binary.LittleEndian.Uint16(blk.buf[10:]) }

// NDPLength returns the length field of the NDP16.
// Call only on blocks that passed [Block.ValidateSize].
func (blk Block) NDPLength() uint16 {
	return binary.LittleEndian.Uint16(blk.buf[int(blk.NDPIndex())+4:])
}

// entry returns the offset and length the i'th entry of the datagram table holds.
func (blk Block) entry(i int) (off, length int) {
	at := int(blk.NDPIndex()) + sizeNDPHeader + i*sizeEntry
	return int(binary.LittleEndian.Uint16(blk.buf[at:])), int(binary.LittleEndian.Uint16(blk.buf[at+2:]))
}

// maxEntries returns the number of entries the datagram table has room for, terminator included.
func (blk Block) maxEntries() int {
	return (int(blk.NDPLength()) - sizeNDPHeader) / sizeEntry
}

// NumDatagrams returns the number of Ethernet frames in the block, as counted
// by [Block.ValidateSize]. It panics if the block did not pass validation.
func (blk Block) NumDatagrams() int {
	if blk.numDatagram == 0 {
		panic("ncm: block not validated")
	}
	return blk.numDatagram - 1
}

// DatagramOffset returns the offset in the block of the i'th Ethernet frame and its length.
// Call only on blocks that passed [Block.ValidateSize], with i below [Block.NumDatagrams].
func (blk Block) DatagramOffset(i int) (off, length int) { return blk.entry(i) }

// Datagram returns the i'th Ethernet frame, a view into the block.
// Call only on blocks that passed [Block.ValidateSize], with i below [Block.NumDatagrams].
func (blk Block) Datagram(i int) []byte {
	off, length := blk.entry(i)
	return blk.buf[off : off+length]
}

// ValidateSize checks the whole block: both headers, every entry of the
// datagram table and that each datagram lies inside the block. After it adds
// no error all datagrams are safe to read, so no frame of a malformed block
// needs to be delivered. It stores the number of datagrams it found for
// [Block.NumDatagrams].
//
// Entries after the first null entry are ignored, as section 3.7 asks.
// It is stricter than the specification where that protects the receiver:
// datagrams may not overlap each other or the headers. A block that chains a
// second NDP16 or carries CRCs is refused with [lneto.ErrUnsupported].
//
// Limits a function declares to the host, such as the largest block, the
// largest datagram and the datagram alignment, are for the caller to check
// with [Block.NumDatagrams] and [Block.DatagramOffset].
//
// The overlap check compares each datagram with those before it, so the time
// taken grows with the square of the number of datagrams.
func (blk *Block) ValidateSize(v *lneto.Validator) { blk.numDatagram = blk.validate(v) }

// validate returns the number of datagrams plus one, or zero after adding an error to v.
func (blk Block) validate(v *lneto.Validator) int {
	b := blk.buf
	if len(b) < sizeNTH+sizeNDPHeader+2*sizeEntry {
		v.AddError(lneto.ErrTruncatedFrame)
		return 0
	}
	if binary.LittleEndian.Uint32(b) != signatureNTH {
		v.AddError(lneto.ErrInvalidField)
		return 0
	}
	if n := int(blk.BlockLength()); binary.LittleEndian.Uint16(b[4:]) != sizeNTH || n != 0 && n != len(b) {
		v.AddError(lneto.ErrInvalidLengthField)
		return 0
	}
	ndp := int(blk.NDPIndex())
	if ndp < sizeNTH || ndp%4 != 0 || ndp+sizeNDPHeader+2*sizeEntry > len(b) {
		v.AddError(lneto.ErrInvalidField)
		return 0
	}
	switch binary.LittleEndian.Uint32(b[ndp:]) {
	case signatureNDP:
	case signatureNDPCRC:
		v.AddError(lneto.ErrUnsupported)
		return 0
	default:
		v.AddError(lneto.ErrInvalidField)
		return 0
	}
	if binary.LittleEndian.Uint16(b[ndp+6:]) != 0 {
		v.AddError(lneto.ErrUnsupported) // Chained NDP16.
		return 0
	}
	size := int(blk.NDPLength())
	if size < sizeNDPHeader+2*sizeEntry || size%4 != 0 || ndp+size > len(b) {
		v.AddError(lneto.ErrInvalidLengthField)
		return 0
	}
	for i, max := 0, blk.maxEntries(); i < max; i++ {
		off, length := blk.entry(i)
		if off == 0 || length == 0 {
			// Null entry, section 3.7: the table ends here.
			return i + 1
		}
		end := off + length
		if off < sizeNTH || length < sizeEthHeader || end > len(b) {
			v.AddError(lneto.ErrInvalidLengthField)
			return 0
		}
		if off < ndp+size && end > ndp {
			v.AddError(lneto.ErrInvalidField) // Datagram over the NDP16.
			return 0
		}
		for j := range i {
			if prev, prevLen := blk.entry(j); off < prev+prevLen && end > prev {
				v.AddError(lneto.ErrInvalidField) // Datagram over another.
				return 0
			}
		}
	}
	v.AddError(lneto.ErrInvalidField) // Table without a null entry.
	return 0
}

// PutHeader writes the [SizeHeader] bytes of a block that carries the one
// Ethernet frame of frameLen bytes found at dst[SizeHeader:]. The frame may be
// written before or after the call. It returns the length of the block.
func PutHeader(dst []byte, frameLen int, seq uint16) (int, error) {
	total := SizeHeader + frameLen
	if frameLen < sizeEthHeader {
		return 0, lneto.ErrTruncatedFrame
	} else if total > 0xffff {
		return 0, lneto.ErrInvalidLengthField
	} else if len(dst) < total {
		return 0, lneto.ErrShortBuffer
	}
	clear(dst[:SizeHeader])
	binary.LittleEndian.PutUint32(dst, signatureNTH)
	binary.LittleEndian.PutUint16(dst[4:], sizeNTH)
	binary.LittleEndian.PutUint16(dst[6:], seq)
	binary.LittleEndian.PutUint16(dst[8:], uint16(total))
	binary.LittleEndian.PutUint16(dst[10:], sizeNTH)
	const ndp = sizeNTH
	binary.LittleEndian.PutUint32(dst[ndp:], signatureNDP)
	binary.LittleEndian.PutUint16(dst[ndp+4:], sizeNDPHeader+2*sizeEntry)
	binary.LittleEndian.PutUint16(dst[ndp+8:], SizeHeader)
	binary.LittleEndian.PutUint16(dst[ndp+10:], uint16(frameLen))
	return total, nil
}
