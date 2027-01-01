package lneto_test

import (
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/soypat/lneto"
)

// referenceSum16 is the RFC 1071 checksum computed one 16-bit word at a time.
func referenceSum16(seed uint16, b []byte) uint16 {
	sum := uint32(seed)
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
		sum = sum&0xffff + sum>>16
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	sum = sum&0xffff + sum>>16
	return ^uint16(sum + sum>>16)
}

// TestCRC791MatchesReference compares the word-at-a-time sum with the
// reference over every length up to a full Ethernet payload.
func TestCRC791MatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	buf := make([]byte, 1500)
	for _, fill := range []string{"random", "zero", "ones"} {
		switch fill {
		case "random":
			rng.Read(buf)
		case "zero":
			clear(buf)
		case "ones":
			for i := range buf {
				buf[i] = 0xff
			}
		}
		for n := 0; n <= len(buf); n++ {
			seed := uint16(rng.Uint32())
			var crc lneto.CRC791
			crc.AddUint16(seed)
			if got, want := crc.PayloadSum16(buf[:n]), referenceSum16(seed, buf[:n]); got != want {
				t.Fatalf("%s length %d seed %#x: got %#x, want %#x", fill, n, seed, got, want)
			}
			// Splitting the data across writes must not change the result.
			split := rng.Intn(n/2+1) * 2
			crc.Reset()
			crc.AddUint16(seed)
			crc.WriteEven(buf[:split])
			if got, want := crc.PayloadSum16(buf[split:n]), referenceSum16(seed, buf[:n]); got != want {
				t.Fatalf("%s length %d split %d: got %#x, want %#x", fill, n, split, got, want)
			}
		}
	}
}

func BenchmarkCRC791PayloadSum16(b *testing.B) {
	buf := make([]byte, 1460)
	rand.New(rand.NewSource(1)).Read(buf)
	b.SetBytes(int64(len(buf)))
	var crc lneto.CRC791
	for i := 0; i < b.N; i++ {
		crc.Reset()
		crc.PayloadSum16(buf)
	}
}
