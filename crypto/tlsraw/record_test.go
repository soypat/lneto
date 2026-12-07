package tlsraw

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
)

// TestNextRecord frames every prefix of a stream of records: whole records come back as written,
// the partial one reports its length once its header is in, and a length past MaxCiphertext fails.
func TestNextRecord(t *testing.T) {
	tests := []struct {
		name    string
		lens    []int // Content lengths of the records written back to back.
		sayLen  int   // Length the last record's header claims; 0 tells the truth.
		wantErr error // Of framing the last record once its header is in; nil for a stream that frames whole.
	}{
		{name: "empty record", lens: []int{0}},
		{name: "several", lens: []int{1, 300, 0, 7}},
		{name: "max", lens: []int{MaxCiphertext}},
		{name: "past max", lens: []int{3, 10}, sayLen: MaxCiphertext + 1, wantErr: lneto.ErrInvalidLengthField},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stream []byte
			var ends []int
			for i, l := range tt.lens {
				say := l
				if i == len(tt.lens)-1 && tt.sayLen != 0 {
					say = tt.sayLen
				}
				rec := []byte{byte(ContentTypeHandshake) + byte(i), 3, 3, byte(say >> 8), byte(say)}
				for j := range l {
					rec = append(rec, byte(i+j))
				}
				stream = append(stream, rec...)
				ends = append(ends, len(stream))
			}
			for cut := range len(stream) + 1 {
				err := checkNextRecord(stream[:cut], stream, ends, tt.sayLen)
				if err != tt.wantErr && (err != nil || cut == len(stream)) {
					t.Fatalf("cut %d: want error %v, got %v", cut, tt.wantErr, err)
				}
			}
		})
	}
}

// checkNextRecord walks b, a prefix of stream whose records end at ends, with NextRecord. Records
// whole in b must come back as stream holds them; the one cut short must report ErrTruncatedFrame,
// with its length when its header is in b. It returns NextRecord's error for a record claiming
// sayLen, or what NextRecord got wrong.
func checkNextRecord(b, stream []byte, ends []int, sayLen int) error {
	start := 0
	for _, end := range ends {
		ct, content, n, err := NextRecord(b[start:])
		headerIn := len(b)-start >= SizeHeaderRecord
		wantN := end - start
		if sayLen != 0 && end == ends[len(ends)-1] {
			wantN = SizeHeaderRecord + sayLen
		}
		switch {
		case !headerIn:
			if n != 0 || err != lneto.ErrTruncatedFrame {
				return fmt.Errorf("headerless record: n=%d err=%v", n, err)
			}
			return nil
		case n != wantN:
			return fmt.Errorf("record at %d: n=%d, want %d", start, n, wantN)
		case err == lneto.ErrInvalidLengthField:
			return err
		case len(b) < end:
			if err != lneto.ErrTruncatedFrame {
				return fmt.Errorf("record at %d cut at %d: err=%v", start, len(b), err)
			}
			return nil
		case err != nil || ct != ContentType(stream[start]) || !bytes.Equal(content, stream[start+SizeHeaderRecord:end]) || cap(content) != len(content):
			return fmt.Errorf("record at %d: ct=%v content of %d err=%v", start, ct, len(content), err)
		}
		start = end
	}
	return nil
}

// TestHandshakeReader feeds a stream of handshake messages to a HandshakeReader in chunks, as
// record contents arrive: every message must come back whole and in order, with Pending
// reporting the bytes fed after it, however chunks and messages straddle.
func TestHandshakeReader(t *testing.T) {
	tests := []struct {
		name    string
		bodies  []int // Body lengths of the messages written back to back.
		chunk   int   // Bytes per Fill call, one record's content; 0 for the whole stream at once.
		buf     int   // HandshakeReader buffer length.
		hold    int   // 1-based message Held until the stream ends; 0 for none.
		wantErr error
	}{
		{name: "one message", bodies: []int{10}, buf: 64},
		{name: "empty body", bodies: []int{0, 0}, buf: 64},
		{name: "messages in one record", bodies: []int{2, 2, 2}, buf: 64},
		{name: "byte at a time", bodies: []int{5, 0, 20}, chunk: 1, buf: 64},
		{name: "chunks straddle messages", bodies: []int{7, 30, 2, 11}, chunk: 9, buf: 64},
		// A record may carry more than the buffer holds: only each message must fit.
		{name: "record past buffer", bodies: []int{40, 40, 40}, buf: 64},
		{name: "message fills buffer", bodies: []int{60, 60}, chunk: 13, buf: 64},
		{name: "message past buffer", bodies: []int{61}, buf: 64, wantErr: lneto.ErrBufferFull},
		{name: "message past buffer after others", bodies: []int{3, 200}, chunk: 5, buf: 64, wantErr: lneto.ErrBufferFull},
		// Hold keeps a message, as a Certificate until CertificateVerify: each later one fits behind it.
		{name: "hold with messages behind", bodies: []int{7, 30, 2, 11}, chunk: 9, buf: 64, hold: 2},
		{name: "hold byte at a time", bodies: []int{5, 20, 3, 9}, chunk: 1, buf: 64, hold: 2},
		{name: "hold record past buffer", bodies: []int{3, 40, 16}, buf: 64, hold: 2},
		{name: "hold and next fill buffer", bodies: []int{3, 40, 16}, chunk: 5, buf: 64, hold: 2},
		{name: "hold last", bodies: []int{3, 56}, chunk: 5, buf: 64, hold: 2},
		{name: "hold and next past buffer", bodies: []int{3, 40, 17}, chunk: 5, buf: 64, hold: 2, wantErr: lneto.ErrBufferFull},
		{name: "hold and next past buffer at once", bodies: []int{40, 17}, buf: 64, hold: 1, wantErr: lneto.ErrBufferFull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stream []byte
			var ends []int
			for i, l := range tt.bodies {
				stream = append(stream, rawMessage(HandshakeType(i+1), l)...)
				ends = append(ends, len(stream))
			}
			chunk := cmp.Or(tt.chunk, len(stream))
			if err := runHandshakeReader(make([]byte, tt.buf), stream, ends, chunk, tt.hold); err != tt.wantErr {
				t.Errorf("want error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

// runHandshakeReader fills a HandshakeReader over buf with stream, chunk bytes per record, and
// drains messages after every Fill, holding the 1-based message hold. stream's messages end at
// ends. It returns Next's error or what the reader got wrong.
func runHandshakeReader(buf, stream []byte, ends []int, chunk, hold int) error {
	var hr HandshakeReader
	hr.Reset(buf)
	if hr.Hold() != nil {
		return errors.New("Hold with no message")
	}
	var held []byte
	fed, got := 0, 0
	for rec := range slices.Chunk(stream, chunk) {
		for len(rec) > 0 {
			n := hr.Fill(rec)
			rec = rec[n:]
			fed += n
			for {
				msg, err := hr.Next()
				if err != nil {
					return err
				} else if msg == nil {
					break
				}
				start := 0
				if got > 0 {
					start = ends[got-1]
				}
				if got+1 == hold {
					pending := hr.Pending()
					if msg = hr.Hold(); hr.Pending() != pending {
						return fmt.Errorf("message %d: Hold changed Pending to %v", got, !pending)
					}
					held = msg
				}
				hr.Fill(nil) // msg stays valid until the next Next, whatever Fill does.
				if !bytes.Equal(msg, stream[start:ends[got]]) || cap(msg) != len(msg) {
					return fmt.Errorf("message %d: got % x", got, msg)
				} else if hr.Pending() != (fed > ends[got]) {
					return fmt.Errorf("message %d: Pending=%v with %d fed", got, hr.Pending(), fed)
				}
				got++
			}
			if n == 0 && len(rec) > 0 {
				return fmt.Errorf("stuck at %d bytes fed", fed)
			}
		}
	}
	if got != len(ends) {
		return fmt.Errorf("got %d messages, want %d", got, len(ends))
	} else if hold > 0 && !bytes.Equal(held, stream[ends[hold-1]-len(held):ends[hold-1]]) {
		return fmt.Errorf("held message %d overwritten: % x", hold-1, held)
	}
	return nil
}

// TestHandshakeReaderSkip reads post-handshake messages as a client does: a NewSessionTicket past
// the buffer is skipped across chunks, every other message comes back whole, a split KeyUpdate
// included. A message past the buffer that is not a ticket keeps ErrBufferFull.
func TestHandshakeReaderSkip(t *testing.T) {
	const ticket, keyUpdate = HandshakeTypeNewSessionTicket, HandshakeTypeKeyUpdate
	tests := []struct {
		name    string
		types   []HandshakeType
		bodies  []int // Body lengths; a ticket past buf is skipped, every other message returned.
		chunk   int   // Bytes per Fill call; 0 for the whole stream at once.
		wantErr error
	}{
		{name: "small ticket returned", types: []HandshakeType{ticket}, bodies: []int{5}},
		{name: "big ticket", types: []HandshakeType{ticket}, bodies: []int{100}},
		{name: "big ticket then KeyUpdate in one record", types: []HandshakeType{ticket, keyUpdate}, bodies: []int{80, 1}},
		{name: "byte at a time", types: []HandshakeType{ticket, keyUpdate}, bodies: []int{100, 1}, chunk: 1},
		{name: "KeyUpdate split 3+2", types: []HandshakeType{ticket, keyUpdate}, bodies: []int{195, 1}, chunk: 101}, // KeyUpdate at 199..204.
		{name: "headers split", types: []HandshakeType{ticket, ticket, keyUpdate}, bodies: []int{70, 90, 1}, chunk: 7},
		{name: "big ticket between KeyUpdates", types: []HandshakeType{keyUpdate, ticket, keyUpdate}, bodies: []int{1, 300, 1}, chunk: 64},
		{name: "big tickets back to back", types: []HandshakeType{ticket, ticket}, bodies: []int{65, 65}, chunk: 30},
		{name: "big KeyUpdate", types: []HandshakeType{keyUpdate}, bodies: []int{100}, wantErr: lneto.ErrBufferFull},
		{name: "big KeyUpdate after ticket", types: []HandshakeType{ticket, keyUpdate}, bodies: []int{100, 100}, chunk: 9, wantErr: lneto.ErrBufferFull},
	}
	const bufLen = 64
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stream []byte
			var ends []int
			for i, typ := range tt.types {
				stream = append(stream, rawMessage(typ, tt.bodies[i])...)
				ends = append(ends, len(stream))
			}
			if err := runHandshakeReaderSkip(make([]byte, bufLen), stream, ends, cmp.Or(tt.chunk, len(stream))); err != tt.wantErr {
				t.Errorf("want error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

// runHandshakeReaderSkip fills a HandshakeReader over buf with stream, chunk bytes per record,
// skipping NewSessionTickets Next refuses with ErrBufferFull. stream's messages end at ends. It
// returns Next's error or what the reader got wrong.
func runHandshakeReaderSkip(buf, stream []byte, ends []int, chunk int) error {
	var hr HandshakeReader
	hr.Reset(buf)
	fed, at := 0, 0 // at indexes the next message due, returned or skipped.
	start := func() int {
		if at == 0 {
			return 0
		}
		return ends[at-1]
	}
	for rec := range slices.Chunk(stream, chunk) {
		for len(rec) > 0 {
			n := hr.Fill(rec)
			rec = rec[n:]
			fed += n
			for {
				msg, err := hr.Next()
				if err == lneto.ErrBufferFull {
					if !hr.Skip(HandshakeTypeNewSessionTicket) {
						return err
					} else if hr.Pending() != (fed != ends[at]) {
						return fmt.Errorf("message %d skipped: Pending=%v with %d fed", at, hr.Pending(), fed)
					}
					at++
					continue
				} else if err != nil {
					return err
				} else if msg == nil {
					break
				}
				if !bytes.Equal(msg, stream[start():ends[at]]) {
					return fmt.Errorf("message %d: got % x", at, msg)
				} else if hr.Pending() != (fed > ends[at]) {
					return fmt.Errorf("message %d: Pending=%v with %d fed", at, hr.Pending(), fed)
				}
				at++
			}
			if n == 0 && len(rec) > 0 {
				return fmt.Errorf("stuck at %d bytes fed", fed)
			}
		}
	}
	if at != len(ends) {
		return fmt.Errorf("got through %d messages, want %d", at, len(ends))
	} else if hr.Pending() {
		return errors.New("Pending after the last message")
	} else if hr.Skip(HandshakeTypeNewSessionTicket) {
		return errors.New("Skip with nothing buffered")
	}
	return nil
}

// rawMessage encodes a handshake message of typ with a body of n bytes counting up.
func rawMessage(typ HandshakeType, n int) []byte {
	msg := []byte{byte(typ), byte(n >> 16), byte(n >> 8), byte(n)}
	for i := range n {
		msg = append(msg, byte(i))
	}
	return msg
}

// TestHalfConn checks SetAEAD validation, Overhead, and Seal and Open against a
// record built by a peer with the raw AEAD. The peer record exists even when
// Seal refuses the content or cannot produce it (Seal never pads), so Open is
// exercised on what a keyed peer could send, RFC 8446 5.2.
func TestHalfConn(t *testing.T) {
	key := make([]byte, 16)
	var iv [12]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range iv {
		iv[i] = byte(0xa0 + i)
	}
	gcm := func(t *testing.T) lcrypto.AEADCipher { return newGCM(t, key) }
	stub := func(tag int) func(*testing.T) lcrypto.AEADCipher {
		return func(*testing.T) lcrypto.AEADCipher { return &stubAEAD{tag: tag, nonce: 12} }
	}
	tests := []struct {
		name           string
		aead           func(t *testing.T) lcrypto.AEADCipher
		content        int // Content length before the content type byte.
		padding        int // Zero bytes after the content type byte, peer record only.
		capShort       int // Bytes the Seal buffer's spare capacity falls short of Overhead.
		wantSetAEADErr error
		wantOverhead   int
		wantSealErr    error
		wantOpenErr    error
	}{
		{name: "gcm", aead: gcm, content: 5, wantOverhead: 17},
		{name: "ccm8", aead: stub(8), content: 5, wantOverhead: 9},
		{name: "empty content", aead: stub(8), wantOverhead: 9},
		{name: "tag 7", aead: stub(7), wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "tag 17", aead: stub(17), wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "tag 0", aead: stub(0), wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "tag negative", aead: stub(-1), wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "tag uint16 overflow", aead: stub(1 << 16), wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "nonce 8", aead: func(*testing.T) lcrypto.AEADCipher { return &stubAEAD{tag: 16, nonce: 8} }, wantSetAEADErr: lneto.ErrInvalidConfig},
		{name: "short buffer", aead: stub(8), content: 5, capShort: 1, wantOverhead: 9, wantSealErr: lneto.ErrShortBuffer},
		{name: "max", aead: gcm, content: MaxPlaintext, wantOverhead: 17},
		{name: "max padded", aead: gcm, content: 100, padding: MaxPlaintext - 100, wantOverhead: 17},
		{name: "content over", aead: gcm, content: MaxPlaintext + 1, wantOverhead: 17, wantSealErr: lneto.ErrInvalidLengthField, wantOpenErr: lneto.ErrInvalidLengthField},
		{name: "padding over", aead: gcm, content: 100, padding: MaxPlaintext - 99, wantOverhead: 17, wantOpenErr: lneto.ErrInvalidLengthField},
		{name: "ccm8 content over", aead: stub(8), content: MaxPlaintext + 1, wantOverhead: 9, wantSealErr: lneto.ErrInvalidLengthField, wantOpenErr: lneto.ErrInvalidLengthField},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sealer, opener HalfConn
			err := sealer.SetAEAD(tt.aead(t), &iv)
			if !errors.Is(err, tt.wantSetAEADErr) {
				t.Fatalf("SetAEAD err=%v, want %v", err, tt.wantSetAEADErr)
			} else if got := sealer.Overhead(); got != tt.wantOverhead {
				t.Fatalf("Overhead=%d, want %d", got, tt.wantOverhead)
			} else if err != nil {
				if sealer.HasKeys() {
					t.Error("rejected AEAD was installed")
				}
				return
			}
			if err = opener.SetAEAD(tt.aead(t), &iv); err != nil {
				t.Fatal(err)
			}
			content := bytes.Repeat([]byte{'a'}, tt.content)

			// Peer record. Sequence number 0 makes the nonce the IV.
			peer := tt.aead(t)
			inner := tt.content + 1 + tt.padding
			want := make([]byte, SizeHeaderRecord+inner, SizeHeaderRecord+inner+peer.Overhead())
			copy(want[SizeHeaderRecord:], content)
			want[SizeHeaderRecord+tt.content] = byte(ContentTypeApplicationData)
			want[0] = byte(ContentTypeApplicationData)
			binary.BigEndian.PutUint16(want[1:3], VersionTLS12)
			binary.BigEndian.PutUint16(want[3:5], uint16(inner+peer.Overhead()))
			sealed := peer.Seal(want[SizeHeaderRecord:SizeHeaderRecord], iv[:], want[SizeHeaderRecord:], want[:SizeHeaderRecord])
			want = want[:SizeHeaderRecord+len(sealed)]

			rec := make([]byte, SizeHeaderRecord+tt.content, SizeHeaderRecord+tt.content+sealer.Overhead()-tt.capShort)
			copy(rec[SizeHeaderRecord:], content)
			rec, err = sealer.Seal(rec, ContentTypeApplicationData)
			if !errors.Is(err, tt.wantSealErr) {
				t.Errorf("Seal err=%v, want %v", err, tt.wantSealErr)
			} else if err == nil && tt.padding == 0 && !bytes.Equal(rec, want) {
				t.Errorf("Seal record=%x, want %x", rec, want)
			}

			got, ct, err := opener.Open(want)
			if !errors.Is(err, tt.wantOpenErr) {
				t.Fatalf("Open err=%v, want %v", err, tt.wantOpenErr)
			} else if err != nil {
				return
			}
			if ct != ContentTypeApplicationData {
				t.Errorf("content type=%d, want application data", ct)
			} else if !bytes.Equal(got, content) {
				t.Errorf("content length=%d, want %d", len(got), len(content))
			}
		})
	}
}

// TestHalfConnSeq checks Seq counts the records sealed or opened since SetAEAD, refused ones
// not, and restarts at SetAEAD and Zeroize.
func TestHalfConnSeq(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 16)
	var iv [12]byte
	var sealer, opener HalfConn
	if err := sealer.SetAEAD(newGCM(t, key), &iv); err != nil {
		t.Fatal(err)
	} else if err = opener.SetAEAD(newGCM(t, key), &iv); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, SizeHeaderRecord+1+sealer.Overhead())
	for i := range uint64(3) {
		if sealer.Seq() != i || opener.Seq() != i {
			t.Fatalf("record %d: Seq sealer=%d opener=%d", i, sealer.Seq(), opener.Seq())
		}
		rec, err := sealer.Seal(buf[:SizeHeaderRecord+1], ContentTypeApplicationData)
		if err != nil {
			t.Fatal(err)
		} else if _, _, err = opener.Open(rec); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sealer.Seal(buf[:SizeHeaderRecord+1:SizeHeaderRecord+1], ContentTypeApplicationData); err != lneto.ErrShortBuffer {
		t.Fatalf("Seal without room err=%v", err)
	} else if sealer.Seq() != 3 {
		t.Errorf("refused Seal moved Seq to %d", sealer.Seq())
	}
	sealer.Zeroize()
	if sealer.Seq() != 0 {
		t.Errorf("Seq=%d after Zeroize", sealer.Seq())
	}
}

// TestEncoderSealRecord checks SealRecord seals as HalfConn.Seal does and leaves
// the Encoder after the sealed record, ready for the next one.
func TestEncoderSealRecord(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 16)
	var iv [12]byte
	content := []byte("hello")
	var direct, viaEnc HalfConn
	if err := direct.SetAEAD(newGCM(t, key), &iv); err != nil {
		t.Fatal(err)
	} else if err = viaEnc.SetAEAD(newGCM(t, key), &iv); err != nil {
		t.Fatal(err)
	}
	rec := make([]byte, SizeHeaderRecord, SizeHeaderRecord+len(content)+direct.Overhead())
	rec[0] = byte(ContentTypeApplicationData)
	binary.BigEndian.PutUint16(rec[1:3], VersionTLS12)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(content)))
	rec = append(rec, content...)
	want, err := direct.Seal(rec, ContentTypeApplicationData)
	if err != nil {
		t.Fatal(err)
	}

	const prefix = 3
	buf := make([]byte, prefix+len(want)+1)
	var e Encoder
	e.Reset(buf, prefix)
	start := e.StartRecord(ContentTypeApplicationData)
	e.Bytes(content)
	e.EndRecord(start)
	e.SealRecord(&viaEnc, start, ContentTypeApplicationData)
	e.Uint8(0xff) // Next write lands after the record.
	if e.IsFailed() {
		t.Fatal("encode failed")
	} else if got := buf[prefix : len(buf)-1]; !bytes.Equal(got, want) {
		t.Fatalf("record %x, want %x", got, want)
	} else if e.Len() != len(buf) || buf[len(buf)-1] != 0xff {
		t.Fatalf("Len=%d, want %d", e.Len(), len(buf))
	}

	e.Reset(make([]byte, len(want)-1), 0) // No room for the tag.
	start = e.StartRecord(ContentTypeApplicationData)
	e.Bytes(content)
	e.EndRecord(start)
	e.SealRecord(&viaEnc, start, ContentTypeApplicationData)
	if !e.IsFailed() {
		t.Fatal("short buffer did not fail")
	}
}

// stubAEAD is an insecure AEAD with configurable tag and nonce sizes, for suites
// such as CCM_8 that the standard library does not implement. Like crypto/cipher
// it reallocates dst when its capacity is short.
type stubAEAD struct{ tag, nonce int }

func (s *stubAEAD) NonceSize() int       { return s.nonce }
func (s *stubAEAD) Overhead() int        { return s.tag }
func (*stubAEAD) Rekey(key []byte) error { return nil }
func (*stubAEAD) Zeroize()               {}
func (s *stubAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	n := len(dst) + len(plaintext) + s.tag
	if cap(dst) < n {
		dst = append(make([]byte, 0, n), dst...)
	}
	out := dst[:n]
	copy(out[len(dst):], plaintext)
	stubTag(out[n-s.tag:], nonce, plaintext, additionalData)
	return out
}
func (s *stubAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < s.tag {
		return nil, lneto.ErrTruncatedFrame
	}
	plain := ciphertext[:len(ciphertext)-s.tag]
	want := make([]byte, s.tag)
	stubTag(want, nonce, plain, additionalData)
	if !bytes.Equal(want, ciphertext[len(plain):]) {
		return nil, lneto.ErrInvalidField
	}
	return append(dst, plain...), nil
}

// stubTag fills tag with an FNV-1a digest of its inputs.
func stubTag(tag, nonce, plaintext, additionalData []byte) {
	h := uint64(14695981039346656037)
	for _, b := range [][]byte{nonce, plaintext, additionalData} {
		for _, c := range b {
			h = (h ^ uint64(c)) * 1099511628211
		}
	}
	for i := range tag {
		tag[i] = byte(h >> (8 * (i % 8)))
	}
}
