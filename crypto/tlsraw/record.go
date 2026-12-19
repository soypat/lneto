package tlsraw

import (
	"encoding/binary"
	"math"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
)

// HalfConn protects the records of one direction, RFC 8446 5.2. It works with any
// AEAD of the TLS 1.3 suites: 12 byte nonce and 8 (CCM_8) or 16 byte tag, checked
// by SetAEAD. Seal and Open do not allocate and work in place. Buffers passed to
// an AEAD escape to the heap, so the nonce lives in the struct.
type HalfConn struct {
	// TODO(soypat): seq, iv and nonce are redundant; any one is derivable from the
	// other two, saving 8 bytes here (48->40 after alignment). Benchmark the stdlib
	// XOR-in/out-of-iv pattern against this copy before dropping a field.
	seq   uint64
	aead  lcrypto.AEADCipher
	iv    [12]byte
	nonce [12]byte // Per-record nonce: iv XOR sequence number.
}

// SetAEAD installs the AEAD keyed with a traffic key and the matching IV, and
// restarts the sequence number. Call [HalfConn.Zeroize] first when replacing an already installed AEAD.
func (hc *HalfConn) SetAEAD(aead lcrypto.AEADCipher, iv *[12]byte) error {
	tag := aead.Overhead()
	if aead.NonceSize() != len(iv) || (tag != 8 && tag != SizeAEADTag) {
		return lneto.ErrInvalidConfig
	}
	hc.seq = 0
	hc.aead = aead
	hc.iv = *iv
	return nil
}

// Seal protects the content in rec[SizeHeaderRecord:] in place and returns the
// complete record. rec's capacity must fit Overhead more bytes.
func (hc *HalfConn) Seal(rec []byte, ct ContentType) ([]byte, error) {
	if !hc.HasKeys() {
		return nil, lneto.ErrBadState // zeroed; Needs SetAEAD to install the keys.
	}
	if len(rec) < SizeHeaderRecord {
		return nil, lneto.ErrShortBuffer
	} else if cap(rec)-len(rec) < hc.Overhead() {
		return nil, lneto.ErrShortBuffer
	} else if len(rec)-SizeHeaderRecord > MaxPlaintext {
		return nil, lneto.ErrInvalidLengthField
	}
	if err := hc.nextNonce(); err != nil {
		return nil, err
	}
	rec = append(rec, byte(ct)) // TLSInnerPlaintext without padding.
	rec[0] = byte(ContentTypeApplicationData)
	binary.BigEndian.PutUint16(rec[1:3], VersionTLS12)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(rec)-SizeHeaderRecord+hc.aead.Overhead()))
	sealed := hc.aead.Seal(rec[SizeHeaderRecord:SizeHeaderRecord], hc.nonce[:], rec[SizeHeaderRecord:], rec[:SizeHeaderRecord])
	return rec[:SizeHeaderRecord+len(sealed)], nil
}

// Open decrypts a complete record in place and returns its content and real content type.
func (hc *HalfConn) Open(rec []byte) (content []byte, ct ContentType, err error) {
	if !hc.HasKeys() {
		return nil, 0, lneto.ErrBadState // zeroed; Needs SetAEAD to install the keys.
	}
	if len(rec) < SizeHeaderRecord+hc.Overhead() {
		return nil, 0, lneto.ErrTruncatedFrame
	} else if ContentType(rec[0]) != ContentTypeApplicationData {
		return nil, 0, lneto.ErrInvalidField
	}
	n := int(binary.BigEndian.Uint16(rec[3:5]))
	if n != len(rec)-SizeHeaderRecord || n > MaxCiphertext {
		return nil, 0, lneto.ErrInvalidLengthField
	}
	if err = hc.nextNonce(); err != nil {
		return nil, 0, err
	}
	plain, err := hc.aead.Open(rec[SizeHeaderRecord:SizeHeaderRecord], hc.nonce[:], rec[SizeHeaderRecord:], rec[:SizeHeaderRecord])
	if err != nil {
		return nil, 0, err
	} else if len(plain) > MaxPlaintext+1 {
		return nil, 0, lneto.ErrInvalidLengthField // TLSInnerPlaintext limit counts the content type and padding, RFC 8446 5.2.
	}
	// Content type is the last non-zero byte; zeros after it are padding.
	i := len(plain) - 1
	for i >= 0 && plain[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, lneto.ErrInvalidField
	}
	return plain[:i], ContentType(plain[i]), nil
}

// nextNonce sets the nonce of the next record and advances the sequence number.
func (hc *HalfConn) nextNonce() error {
	if hc.seq == math.MaxUint64 {
		return lneto.ErrExhausted // Sequence numbers must not wrap; rekey instead.
	}
	hc.nonce = hc.iv
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], hc.seq)
	for i := range seq {
		hc.nonce[4+i] ^= seq[i]
	}
	hc.seq++
	return nil
}

// Overhead returns the bytes Seal adds after the content: the content type byte
// and the AEAD tag. It is 0 when HasKeys is false.
func (hc *HalfConn) Overhead() int {
	if !hc.HasKeys() {
		return 0
	}
	return 1 + hc.aead.Overhead()
}

// Seq returns the records sealed or opened since SetAEAD: the sequence number of the next.
func (hc *HalfConn) Seq() uint64 { return hc.seq }

// HasKeys reports whether SetAEAD installed keys since the last Zeroize.
func (hc *HalfConn) HasKeys() bool { return hc.aead != nil }

// Zeroize zeroes state and calls Zeroize on the AEAD.
// After calling Zeroize SetAEAD must be called before reuse.
func (hc *HalfConn) Zeroize() {
	if hc.HasKeys() {
		hc.aead.Zeroize()
	}
	*hc = HalfConn{} // "Removes" keys. HasKeys returns false after Zeroize.
}

// NextRecord frames the record at the start of b, RFC 8446 5.1. n is the record's length, header
// included, as soon as its header is in b; err is [lneto.ErrTruncatedFrame] until all n bytes are,
// and [lneto.ErrInvalidLengthField] for a length past [MaxCiphertext]. content is capacity capped.
func NextRecord(b []byte) (ct ContentType, content []byte, n int, err error) {
	if len(b) < SizeHeaderRecord {
		return 0, nil, 0, lneto.ErrTruncatedFrame
	}
	length := int(binary.BigEndian.Uint16(b[3:5]))
	n = SizeHeaderRecord + length
	if length > MaxCiphertext {
		return 0, nil, n, lneto.ErrInvalidLengthField
	} else if len(b) < n {
		return 0, nil, n, lneto.ErrTruncatedFrame
	}
	return ContentType(b[0]), b[SizeHeaderRecord:n:n], n, nil
}

// HandshakeReader reassembles handshake messages from record content, RFC 8446 5.1: a message
// may span records and a record may carry several. Fill and Next return whole messages; only a
// message, not a record's content, must fit the buffer. Skip drops one that does not, as a
// client does with a large NewSessionTicket after the handshake. Hold keeps one, as a
// Certificate until CertificateVerify: each later message must fit behind it.
type HandshakeReader struct {
	buf      []byte
	off, end int // buf[off:end] is filled and not yet released.
	held     int // Length of the message the last Next returned, still valid; 0 if none.
	kept     int // buf[:kept] holds messages Hold keeps until Reset; Fill and Next use buf[kept:].
	skip     int // Body bytes of a skipped message Fill still drops.
}

// Reset sets the reassembly buffer and drops all state.
func (hr *HandshakeReader) Reset(buf []byte) { *hr = HandshakeReader{buf: buf} }

// Fill drops what is left of a skipped message, then copies as much of content as fits. It
// returns the bytes taken, dropped included. Drain messages with Next until it returns nil to
// make room for the rest. Callers reject empty handshake records, RFC 8446 5.1.
func (hr *HandshakeReader) Fill(content []byte) (n int) {
	if hr.skip > 0 {
		n = min(hr.skip, len(content))
		hr.skip -= n
		content = content[n:]
	}
	if hr.held == 0 && hr.off > hr.kept {
		hr.compact() // Bytes move only while no message is held.
	}
	copied := copy(hr.buf[hr.end:], content)
	hr.end += copied
	return n + copied
}

// Next releases the message it returned last and returns the next whole one, header included,
// or nil when none is. The message stays valid until the following Next. It returns
// [lneto.ErrBufferFull] for a message larger than the buffer.
func (hr *HandshakeReader) Next() (msg []byte, err error) {
	hr.off += hr.held
	hr.held = 0
	filled := hr.buf[hr.off:hr.end]
	if len(filled) >= SizeHeaderHandshake {
		n := SizeHeaderHandshake + uint24(filled[1:])
		if n > len(hr.buf)-hr.kept {
			return nil, lneto.ErrBufferFull
		} else if n <= len(filled) {
			hr.held = n
			return filled[:n:n], nil
		}
	}
	hr.compact()
	return nil, nil
}

// Pending reports bytes filled after the message Next returned last, or a skipped message not
// yet dropped whole: RFC 8446 5.1 forbids both across a key change and before a record of another
// type. Bytes not yet filled are the caller's to account.
func (hr *HandshakeReader) Pending() bool { return hr.end > hr.off+hr.held || hr.skip > 0 }

// Skip releases the message Next returned last, then drops the next one, buffered whole or in
// part, if its header is in and its type is allow. Fill drops the rest of its body as it
// arrives. It reports whether a message was skipped; meant after Next returns [lneto.ErrBufferFull].
func (hr *HandshakeReader) Skip(allow HandshakeType) bool {
	hr.off += hr.held
	hr.held = 0
	filled := hr.buf[hr.off:hr.end]
	if len(filled) < SizeHeaderHandshake || HandshakeType(filled[0]) != allow {
		return false
	}
	n := SizeHeaderHandshake + uint24(filled[1:])
	drop := min(n, len(filled))
	clear(filled[:drop])
	hr.off += drop
	hr.skip = n - drop
	return true
}

// Hold moves the message Next returned last to the front of the free buffer and keeps it there
// until Reset; later messages fill the buffer behind it. It returns the message's new view, nil if none.
func (hr *HandshakeReader) Hold() []byte {
	if hr.held == 0 {
		return nil
	}
	hr.compact()
	end := hr.kept + hr.held
	msg := hr.buf[hr.kept:end:end]
	hr.kept, hr.off, hr.held = end, end, 0
	return msg
}

// compact moves the bytes not yet released to the front of the free buffer.
func (hr *HandshakeReader) compact() {
	hr.end = hr.kept + copy(hr.buf[hr.kept:], hr.buf[hr.off:hr.end])
	hr.off = hr.kept
}

func uint24(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }

// Zeroize clears the buffer and drops all state, keeping the buffer.
func (hr *HandshakeReader) Zeroize() {
	clear(hr.buf)
	hr.Reset(hr.buf)
}
