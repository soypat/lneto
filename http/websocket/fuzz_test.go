package websocket

import (
	"bytes"
	"math"
	"slices"
	"testing"

	"github.com/soypat/lneto"
)

// The go generate command below adds the fuzz corpus in the cache to git VCS.
//
//go:generate mv $(go env GOCACHE)/fuzz/github.com/soypat/lneto/http/websocket/. testdata/fuzz/
func FuzzHeaderPut(f *testing.F) {
	testCases := []struct {
		payloadLen uint64
		maskKey    uint32
	}{
		{maskKey: 0, payloadLen: 20},
		{maskKey: 0xa2312434, payloadLen: math.MaxUint16 + 20},
		{maskKey: 0, payloadLen: math.MaxUint16 + 20},
		{maskKey: 0xa2312434, payloadLen: 20},
	}
	for _, tc := range testCases {
		f.Add(tc.payloadLen, tc.maskKey)
	}
	f.Fuzz(func(t *testing.T, payloadLen uint64, mask uint32) {
		h := Header{Type: FrameBinary, PayloadLength: payloadLen, Masked: mask != 0, MaskKey: mask}
		var buf [MaxHeaderSize]byte
		n, err := h.Put(buf[:])
		if payloadLen > math.MaxInt64 && err == lneto.ErrInvalidLengthField {
			return
		} else if err != nil {
			panic(err)
		}
		hgot, n2, err := ParseHeader(buf[:n])
		if err != nil {
			panic(err)
		}
		if n2 != n {
			panic("lengths not equal over wire")
		}
		if h != hgot {
			panic("encoding not match decoding")
		}
	})
}

func FuzzMask(f *testing.F) {
	testCases := []struct {
		data    []byte
		maskKey uint32
	}{
		{data: []byte("asd\x00ASd\xff\xf0"), maskKey: 0xa2312434},
		{data: []byte("asd\x00ASd\xff\xf0"), maskKey: 0},
	}
	for _, tc := range testCases {
		f.Add(tc.data, tc.maskKey)
	}
	f.Fuzz(func(t *testing.T, data []byte, maskKey uint32) {
		if len(data) == 0 {
			return
		}
		expect := append([]byte{}, data...)
		expectKey := mask(maskKey, expect)
		got := append([]byte{}, data...)
		got1, got2 := got[:len(data)/2+1], got[len(data)/2+1:]
		expect1 := expect[:len(got1)]
		gotKey := maskWS(maskKey, got1)
		if !bytes.Equal(expect1, got1) {
			t.Errorf("expected %q, got %q", expect1, got1)
		}
		// Proceed with next mask op
		expect2 := expect[len(got1):]
		gotKey = maskWS(gotKey, got2)
		if !bytes.Equal(expect2, got2) {
			t.Errorf("second mask op expected %q, got %q", expect2, got2)
		}
		if expectKey != gotKey {
			t.Errorf("bad mask key, expect %v, got %v", expectKey, gotKey)
		}
	})
}

func FuzzLoopbackMessage(f *testing.F) {
	testCases := []struct {
		data    []byte
		maskKey uint32
	}{
		{data: []byte("asd\x00ASd\xff\xf0"), maskKey: 0xa2312434},
		{data: []byte("asd\x00ASd\xff\xf0"), maskKey: 0},
	}
	for _, tc := range testCases {
		f.Add(tc.data, tc.maskKey)
	}
	f.Fuzz(func(t *testing.T, dataCanon []byte, maskKey uint32) {
		cl, sv, entropy := testPair(t)
		entropy.calls = maskKey
		buf := make([]byte, len(dataCanon)+MaxHeaderSize)
		written, np, err := cl.Seal(buf, dataCanon, FrameBinary, true)
		if err != nil {
			t.Fatal(err)
		} else if np != len(dataCanon) {
			t.Error("expected message sealed whole", np, len(dataCanon))
		}
		n, b, typ, done, err := sv.Recv(buf[:written])
		if err != nil {
			t.Error(err)
		}
		if !bytes.Equal(b, dataCanon) {
			t.Errorf("data loopback failed\ngot:\n\t%q\nexpect:\n\t%q", b, dataCanon)
		}
		if typ != FrameBinary || !done {
			t.Error("message not received", typ, done)
		}
		if n != written {
			t.Error("read bytes not match bytes written over loopback", n, written)
		}
	})
}

// FuzzHandlerRecv has what is received not depend on how it arrives, whatever it is.
func FuzzHandlerRecv(f *testing.F) {
	for _, frames := range [][]testFrame{
		{text("hello"), ping("a"), closing(StatusNormalClosure, "bye")},
		{part(FrameText, "a"), ping(""), pong("\x00\x00\x00\x01"), part(FrameContinuation, ""), frame(FrameContinuation, "b")},
		{frame(FrameBinary, string(make([]byte, 300))), frame(FrameClose, "")},
		{raw("\x82\xff\x7f\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00a")},
	} {
		for _, role := range []Role{RoleClient, RoleServer} {
			var wire []byte
			for _, frame := range frames {
				wire = frame.append(wire, role.peer())
			}
			f.Add(wire, role == RoleClient)
		}
	}
	f.Fuzz(func(t *testing.T, wire []byte, isClient bool) {
		h, sv, _ := testPair(t)
		role := RoleClient
		if !isClient {
			h, role = sv, RoleServer
		}
		want, err := allAtOnce.record(h, role, wire)
		if err != nil {
			t.Fatal(err)
		}
		got, err := arrival{window: MinBufferSize, step: 1}.record(h, role, wire)
		if err != nil {
			t.Fatal(err)
		} else if got.err != want.err || got.status != want.status || got.reason != want.reason ||
			!slices.Equal(got.msgs, want.msgs) || !slices.Equal(got.sent, want.sent) {
			t.Errorf("at once:\n\t%+v\none byte at a time:\n\t%+v", want, got)
		}
	})
}
