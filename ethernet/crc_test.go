package ethernet

import (
	"encoding/binary"
	"testing"
)

func TestCRC32Search(t *testing.T) {
	// Helper to create test data with CRC appended at a specific position.
	makeDataWithCRC := func(payloadLen int) []byte {
		data := make([]byte, payloadLen+4)
		for i := range data[:payloadLen] {
			data[i] = byte(i)
		}
		crc := CRC32(data[:payloadLen])
		binary.LittleEndian.PutUint32(data[payloadLen:], crc)
		return data
	}

	t.Run("finds CRC at end", func(t *testing.T) {
		data := makeDataWithCRC(100)
		off := CRC32Search(data, 0)
		if off != 100 {
			t.Errorf("expected offset 100, got %d", off)
		}
	})

	t.Run("finds CRC with minOff before CRC", func(t *testing.T) {
		data := makeDataWithCRC(100)
		off := CRC32Search(data, 50)
		if off != 100 {
			t.Errorf("expected offset 100, got %d", off)
		}
	})

	t.Run("finds CRC with minOff exactly at CRC", func(t *testing.T) {
		data := makeDataWithCRC(100)
		off := CRC32Search(data, 100)
		if off != 100 {
			t.Errorf("expected offset 100, got %d", off)
		}
	})

	t.Run("returns -1 when minOff past CRC", func(t *testing.T) {
		data := makeDataWithCRC(100)
		off := CRC32Search(data, 101)
		if off != -1 {
			t.Errorf("expected -1, got %d", off)
		}
	})

	t.Run("returns -1 when no valid CRC", func(t *testing.T) {
		data := make([]byte, 100)
		for i := range data {
			data[i] = byte(i)
		}
		off := CRC32Search(data, 0)
		if off != -1 {
			t.Errorf("expected -1, got %d", off)
		}
	})

	t.Run("returns -1 when data too short", func(t *testing.T) {
		data := []byte{1, 2, 3}
		off := CRC32Search(data, 0)
		if off != -1 {
			t.Errorf("expected -1, got %d", off)
		}
	})

	t.Run("handles negative minOff", func(t *testing.T) {
		data := makeDataWithCRC(20)
		off := CRC32Search(data, -5)
		if off != 20 {
			t.Errorf("expected offset 20, got %d", off)
		}
	})

	t.Run("finds CRC at position 0", func(t *testing.T) {
		// Empty payload, just CRC
		data := make([]byte, 4)
		crc := CRC32(nil)
		binary.LittleEndian.PutUint32(data, crc)
		off := CRC32Search(data, 0)
		if off != 0 {
			t.Errorf("expected offset 0, got %d", off)
		}
	})

	t.Run("finds first valid CRC when multiple could match", func(t *testing.T) {
		// Create data where CRC is at position 50
		data := makeDataWithCRC(50)
		// Extend with more bytes (the search should still find first match)
		data = append(data, make([]byte, 50)...)
		off := CRC32Search(data, 0)
		if off != 50 {
			t.Errorf("expected offset 50 (first match), got %d", off)
		}
	})
}

var katFrame = []byte("123456789")

// TestCRC32KnownAnswer pins CRC32 to IEEE 802.3 CRC-32 (check value of "123456789").
// The other tests only feed CRC32's output back into CRC32Search, so a wrong
// polynomial or table would go unnoticed.
func TestCRC32KnownAnswer(t *testing.T) {
	const want uint32 = 0xCBF43926
	if got := CRC32(katFrame); got != want {
		t.Fatalf("CRC32=%#08x, want %#08x", got, want)
	}
	// FCS appended little-endian: CRC over data+FCS yields the fixed IEEE residue.
	buf := binary.LittleEndian.AppendUint32(append([]byte{}, katFrame...), want)
	if got := CRC32(buf); got != 0x2144DF1C {
		t.Fatalf("residue=%#08x, want 0x2144df1c", got)
	}
	if off := CRC32Search(buf, 0); off != len(katFrame) {
		t.Fatalf("CRC32Search=%d, want %d", off, len(katFrame))
	}
}

// TestCRC32NoAllocs checks that once warm, CRC32 and CRC32Search never touch the heap.
func TestCRC32NoAllocs(t *testing.T) {
	CRC32(nil) // build hash/crc32's lazy tables.
	allocs := testing.AllocsPerRun(100, func() {
		_ = CRC32(katFrame)
		_ = CRC32Search(katFrame, 0)
	})
	if allocs != 0 {
		t.Fatalf("got %v allocs per run, want 0", allocs)
	}
}
