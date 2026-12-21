package websocket

import (
	"math"
	"testing"

	"github.com/soypat/lneto"
)

// TestHeader encodes and decodes headers on both sides of where the encoding of the payload length changes.
func TestHeader(t *testing.T) {
	for _, tc := range []struct {
		payload  uint64
		wantSize int // Less the masking key.
		wantErr  error
	}{
		{payload: 0, wantSize: 2},
		{payload: 125, wantSize: 2},
		{payload: 126, wantSize: 4},
		{payload: math.MaxUint16, wantSize: 4},
		{payload: math.MaxUint16 + 1, wantSize: 10},
		{payload: 1 << 31, wantSize: 10}, // Negative as 32 bit int.
		{payload: math.MaxInt64, wantSize: 10},
		{payload: math.MaxInt64 + 1, wantSize: 10, wantErr: lneto.ErrInvalidLengthField},
	} {
		plain := Header{PayloadLength: tc.payload, Type: FrameBinary}
		masked := Header{PayloadLength: tc.payload, Type: FrameText, Fin: true, Rsv: 0b101, Masked: true, MaskKey: 0xa2312434}
		zeroKey := Header{PayloadLength: tc.payload, Type: FrameContinuation, Fin: true, Masked: true}
		for _, hdr := range []Header{plain, masked, zeroKey} {
			wantSize := tc.wantSize
			if hdr.Masked {
				wantSize += 4
			}
			if err := testHeader(hdr, wantSize); err != tc.wantErr {
				t.Errorf("%s masked=%t: want error %v, got %v", hdr, hdr.Masked, tc.wantErr, err)
			}
		}
	}
}

// testHeader puts hdr in a buffer of every length up to wantSize and parses it back from every length too.
func testHeader(hdr Header, wantSize int) error {
	var buf [MaxHeaderSize]byte
	for size := range wantSize {
		if _, err := hdr.Put(buf[:size]); err != lneto.ErrShortBuffer {
			return errTest("header put in short buffer")
		}
	}
	n, err := hdr.Put(buf[:wantSize])
	if err != nil {
		return err
	} else if n != wantSize || hdr.Size() != wantSize {
		return errTest("unexpected header size")
	}
	for size := range wantSize {
		if _, _, err := ParseHeader(buf[:size]); err != lneto.ErrTruncatedFrame {
			return errTest("header parsed from truncated buffer")
		}
	}
	got, n, err := ParseHeader(buf[:])
	if err != nil {
		return err
	} else if n != wantSize || got != hdr {
		return errTest("decoded header not what was encoded: " + got.String())
	}
	return nil
}

func TestParseHeaderInvalid(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wire    string
		wantErr error
	}{
		{name: "reserved frame", wire: "\x83\x00", wantErr: lneto.ErrInvalidField},
		{name: "last reserved frame", wire: "\x87\x00", wantErr: lneto.ErrInvalidField},
		{name: "reserved control frame", wire: "\x8b\x00", wantErr: lneto.ErrInvalidField},
		{name: "last reserved control frame", wire: "\x8f\x00", wantErr: lneto.ErrInvalidField},
		{name: "fragmented ping", wire: "\x09\x00", wantErr: lneto.ErrInvalidField},
		{name: "ping too large", wire: "\x89\x7e\x00\x7e", wantErr: lneto.ErrInvalidLengthField},
		{name: "16 bit length not needed", wire: "\x82\x7e\x00\x7d", wantErr: lneto.ErrInvalidLengthField},
		{name: "64 bit length not needed", wire: "\x82\x7f\x00\x00\x00\x00\x00\x00\xff\xff", wantErr: lneto.ErrInvalidLengthField},
		{name: "negative length", wire: "\x82\x7f\x80\x00\x00\x00\x00\x00\x00\x00", wantErr: lneto.ErrInvalidLengthField},
	} {
		if hdr, n, err := ParseHeader([]byte(tc.wire)); err != tc.wantErr || n != 0 {
			t.Errorf("%s: want error %v, got %v with n=%d %s", tc.name, tc.wantErr, err, n, hdr)
		}
	}
}
