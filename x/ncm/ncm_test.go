package ncm

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/x/xnet"
)

// validate returns the error [Block.ValidateSize] finds in b.
func validate(b []byte) (Block, error) {
	blk, err := NewBlock(b)
	if err != nil {
		return blk, err
	}
	var v lneto.Validator
	blk.ValidateSize(&v)
	return blk, v.ErrPop()
}

// frame returns an Ethernet frame of n bytes filled with fill.
func frame(n int, fill byte) []byte { return bytes.Repeat([]byte{fill}, n) }

// build returns a block of size bytes with its NDP16 at ndp, holding entries as
// index and length pairs. It adds no terminator. Datagram bytes are their entry number.
func build(size, ndp int, entries ...[2]int) []byte {
	b := make([]byte, size)
	// Datagrams go first so that one placed over a header does not corrupt it.
	for i, e := range entries {
		if e[0] != 0 && e[0]+e[1] <= size {
			copy(b[e[0]:], frame(e[1], byte(i+1)))
		}
	}
	copy(b, "NCMH")
	binary.LittleEndian.PutUint16(b[4:], sizeNTH)
	binary.LittleEndian.PutUint16(b[8:], uint16(size))
	binary.LittleEndian.PutUint16(b[10:], uint16(ndp))
	copy(b[ndp:], "NCM0")
	binary.LittleEndian.PutUint16(b[ndp+4:], uint16(sizeNDPHeader+sizeEntry*(len(entries)+1)))
	clear(b[ndp+6 : ndp+sizeNDPHeader+sizeEntry*(len(entries)+1)])
	for i, e := range entries {
		at := ndp + sizeNDPHeader + i*sizeEntry
		binary.LittleEndian.PutUint16(b[at:], uint16(e[0]))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(e[1]))
	}
	return b
}

func TestPutHeader(t *testing.T) {
	const seq = 65535
	for _, size := range []int{sizeEthHeader, 60, 1514} {
		eth := frame(size, 7)
		buf := make([]byte, SizeHeader+size)
		copy(buf[SizeHeader:], eth)
		n, err := PutHeader(buf, size, seq)
		if err != nil || n != len(buf) {
			t.Fatalf("frame of %d: PutHeader = %d, %v", size, n, err)
		}
		blk, err := validate(buf)
		if err != nil {
			t.Fatalf("frame of %d: %v", size, err)
		}
		if blk.Sequence() != seq || int(blk.BlockLength()) != n || blk.NumDatagrams() != 1 {
			t.Errorf("frame of %d: seq=%d length=%d datagrams=%d", size, blk.Sequence(), blk.BlockLength(), blk.NumDatagrams())
		}
		if !bytes.Equal(blk.Datagram(0), eth) {
			t.Errorf("frame of %d: datagram differs", size)
		}
		if off, length := blk.DatagramOffset(0); off != SizeHeader || length != size || (off+sizeEthHeader)%4 != 0 {
			t.Errorf("frame of %d: datagram at %d, length %d", size, off, length)
		}
	}
}

func TestPutHeaderErrors(t *testing.T) {
	var buf [SizeHeader + 64]byte
	for _, tc := range []struct {
		dst      []byte
		frameLen int
		want     error
	}{
		{dst: buf[:], frameLen: sizeEthHeader - 1, want: lneto.ErrTruncatedFrame},
		{dst: buf[:], frameLen: 65, want: lneto.ErrShortBuffer},
		{dst: buf[:SizeHeader], frameLen: sizeEthHeader, want: lneto.ErrShortBuffer},
		{dst: make([]byte, 1<<16+SizeHeader), frameLen: 1<<16 - SizeHeader, want: lneto.ErrInvalidLengthField},
	} {
		if n, err := PutHeader(tc.dst, tc.frameLen, 1); err != tc.want || n != 0 {
			t.Errorf("frame of %d in buffer of %d: got %d, %v; want %v", tc.frameLen, len(tc.dst), n, err, tc.want)
		}
	}
}

// Any change to the headers of a block is refused, except to the sequence number.
func TestValidateSizeCorruptHeader(t *testing.T) {
	buf := make([]byte, SizeHeader+64)
	n, err := PutHeader(buf, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 4, 8, 10, 12, 16, 18, 20, 22} {
		bad := bytes.Clone(buf[:n])
		bad[offset] ^= 1
		if _, err := validate(bad); err == nil {
			t.Errorf("accepted block with byte %d changed", offset)
		}
	}
}

func TestValidateSize(t *testing.T) {
	const size = 256
	chained := build(size, 12, [2]int{64, 60})
	binary.LittleEndian.PutUint16(chained[12+6:], 128)
	crc := build(size, 12, [2]int{64, 60})
	copy(crc[12:], "NCM1")
	zeroLength := build(size, 12, [2]int{64, 60})
	binary.LittleEndian.PutUint16(zeroLength[8:], 0)
	unterminated := build(size, 12, [2]int{64, 60})
	binary.LittleEndian.PutUint16(unterminated[12+4:], sizeNDPHeader+sizeEntry)
	ndpPastEnd := build(size, 12, [2]int{64, 60})
	binary.LittleEndian.PutUint16(ndpPastEnd[10:], size-12)
	ndpLengthPastEnd := build(size, 240, [2]int{64, 60})
	binary.LittleEndian.PutUint16(ndpLengthPastEnd[240+4:], 20)
	fullTable := build(size, 12, [2]int{64, 60}, [2]int{128, 60})
	binary.LittleEndian.PutUint16(fullTable[12+4:], sizeNDPHeader+2*sizeEntry)

	for _, tc := range []struct {
		name  string
		block []byte
		want  error
		// lengths of the datagrams of a valid block.
		datagrams []int
	}{
		{name: "one", block: build(size, 12, [2]int{64, 60}), datagrams: []int{60}},
		{name: "three, out of order, table last", block: build(size, 224, [2]int{128, 60}, [2]int{12, 14}, [2]int{64, 60}), datagrams: []int{60, 14, 60}},
		{name: "empty", block: build(size, 12, [2]int{0, 0}), datagrams: []int{}},
		{name: "entries after null ignored", block: build(size, 12, [2]int{64, 60}, [2]int{0, 0}, [2]int{4, 5000}), datagrams: []int{60}},
		{name: "zero index is null", block: build(size, 12, [2]int{64, 60}, [2]int{0, 60}), datagrams: []int{60}},
		{name: "zero length is null", block: build(size, 12, [2]int{64, 60}, [2]int{128, 0}), datagrams: []int{60}},
		{name: "zero block length", block: zeroLength, datagrams: []int{60}},
		{name: "table without null entry", block: fullTable, want: lneto.ErrInvalidField},
		{name: "table of one entry", block: unterminated, want: lneto.ErrInvalidLengthField},
		{name: "chained NDP", block: chained, want: lneto.ErrUnsupported},
		{name: "CRC", block: crc, want: lneto.ErrUnsupported},
		{name: "datagram past the end", block: build(size, 12, [2]int{200, 60}), want: lneto.ErrInvalidLengthField},
		{name: "datagram shorter than a header", block: build(size, 12, [2]int{64, 13}), want: lneto.ErrInvalidLengthField},
		{name: "datagram over the NTH", block: build(size, 128, [2]int{8, 60}), want: lneto.ErrInvalidLengthField},
		{name: "datagram over the NDP", block: build(size, 64, [2]int{60, 60}), want: lneto.ErrInvalidField},
		{name: "datagrams overlap", block: build(size, 12, [2]int{64, 60}, [2]int{120, 60}), want: lneto.ErrInvalidField},
		// A later broken entry must not allow delivery of an earlier valid frame.
		{name: "second datagram broken", block: build(size, 12, [2]int{64, 60}, [2]int{128, 200}), want: lneto.ErrInvalidLengthField},
		{name: "NDP index unaligned", block: build(size, 14, [2]int{64, 60}), want: lneto.ErrInvalidField},
		{name: "NDP past the end", block: ndpPastEnd, want: lneto.ErrInvalidField},
		{name: "NDP length past the end", block: ndpLengthPastEnd, want: lneto.ErrInvalidLengthField},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blk, err := validate(tc.block)
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			} else if err != nil {
				return
			}
			if blk.NumDatagrams() != len(tc.datagrams) {
				t.Fatalf("%d datagrams, want %d", blk.NumDatagrams(), len(tc.datagrams))
			}
			for i, want := range tc.datagrams {
				if got := blk.Datagram(i); !bytes.Equal(got, frame(want, byte(i+1))) {
					t.Errorf("datagram %d: got % x", i, got)
				}
			}
		})
	}
}

func TestNewBlockShort(t *testing.T) {
	if _, err := NewBlock(make([]byte, sizeNTH+sizeNDPHeader+2*sizeEntry-1)); err != lneto.ErrTruncatedFrame {
		t.Errorf("got %v", err)
	}
	// A zero Block must fail validation, not panic.
	var v lneto.Validator
	var zero Block
	zero.ValidateSize(&v)
	if err := v.ErrPop(); err != lneto.ErrTruncatedFrame {
		t.Errorf("zero Block: got %v", err)
	}
}

// NumDatagrams must refuse a block that was not validated, that failed
// validation, or that failed it after passing once.
func TestNumDatagramsNeedsValidation(t *testing.T) {
	panics := func(blk Block) (panicked bool) {
		defer func() { panicked = recover() != nil }()
		blk.NumDatagrams()
		return false
	}
	b := build(256, 12, [2]int{64, 60})
	blk, err := NewBlock(b)
	if err != nil {
		t.Fatal(err)
	}
	if !panics(blk) {
		t.Error("no panic before ValidateSize")
	}
	var v lneto.Validator
	blk.ValidateSize(&v)
	if err = v.ErrPop(); err != nil || panics(blk) || blk.NumDatagrams() != 1 {
		t.Fatalf("valid block: err=%v", err)
	}
	b[0] = 0 // Break the signature of the validated block.
	blk.ValidateSize(&v)
	if err = v.ErrPop(); err == nil || !panics(blk) {
		t.Errorf("no panic after a failed ValidateSize, err=%v", err)
	}
}

func TestRawData(t *testing.T) {
	b := build(256, 12, [2]int{64, 60})
	blk, err := NewBlock(b)
	if err != nil {
		t.Fatal(err)
	}
	if raw := blk.RawData(); &raw[0] != &b[0] || len(raw) != len(b) {
		t.Error("RawData is not the buffer the block was created with")
	}
}

func TestReceiveNoAllocs(t *testing.T) {
	block := build(256, 12, [2]int{64, 60}, [2]int{128, 60})
	var v lneto.Validator
	total := 0
	allocs := testing.AllocsPerRun(100, func() {
		blk, _ := NewBlock(block)
		blk.ValidateSize(&v)
		if v.HasError() {
			panic(v.ErrPop())
		}
		for i := range blk.NumDatagrams() {
			total += len(blk.Datagram(i))
		}
	})
	if allocs != 0 || total == 0 {
		t.Errorf("%v allocations, %d bytes read", allocs, total)
	}
}

func FuzzBlock(f *testing.F) {
	buf := make([]byte, SizeHeader+64)
	n, _ := PutHeader(buf, 64, 1)
	f.Add(buf[:n])
	f.Add(build(256, 224, [2]int{128, 60}, [2]int{12, 14}, [2]int{64, 60}))
	f.Fuzz(func(t *testing.T, b []byte) {
		blk, err := validate(b)
		if err != nil {
			return
		}
		used := make([]bool, len(b))
		for i := range blk.NumDatagrams() {
			off, length := blk.DatagramOffset(i)
			if off < sizeNTH || length < sizeEthHeader || len(blk.Datagram(i)) != length {
				t.Fatalf("datagram %d at %d, length %d", i, off, length)
			}
			for at := off; at < off+length; at++ {
				if used[at] {
					t.Fatalf("datagram %d shares byte %d", i, at)
				}
				used[at] = true
			}
		}
	})
}

// shuttle moves one Ethernet frame each way between two stacks, each in a block of its own.
func shuttle(t *testing.T, a, b *xnet.StackAsync, seq *uint16) {
	t.Helper()
	var tx [SizeHeader + 1514]byte
	for _, pair := range [][2]*xnet.StackAsync{{a, b}, {b, a}} {
		n, err := pair[0].EgressEthernet(tx[SizeHeader:])
		if err != nil {
			t.Fatal(err)
		} else if n == 0 {
			continue
		}
		*seq++
		total, err := PutHeader(tx[:], n, *seq)
		if err != nil {
			t.Fatal(err)
		}
		blk, err := validate(tx[:total])
		if err != nil {
			t.Fatal(err)
		}
		for i := range blk.NumDatagrams() {
			if err = pair[1].IngressEthernet(blk.Datagram(i)); err != nil && err != lneto.ErrPacketDrop {
				t.Fatal(err)
			}
		}
	}
}

// Two stacks resolve each other, connect and exchange data with every frame carried in a block.
func TestStackAsyncOverBlocks(t *testing.T) {
	const port = 80
	addrs := [2][4]byte{{192, 168, 7, 1}, {192, 168, 7, 2}}
	var stacks [2]xnet.StackAsync
	var conns [2]tcp.Conn
	for i := range stacks {
		err := stacks[i].Reset(xnet.StackConfig{
			StaticAddress4:    addrs[i],
			HardwareAddress:   [6]byte{2, 0, 0, 0, 0, byte(i + 1)},
			RandSeed:          int64(i + 1),
			Hostname:          "ncm",
			MTU:               1500,
			MaxActiveTCPPorts: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		err = conns[i].Configure(tcp.ConnConfig{
			RxBuf:             make([]byte, 2048),
			TxBuf:             make([]byte, 2048),
			TxPacketQueueSize: 4,
			RWBackoff:         func(uint) time.Duration { return time.Millisecond },
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	server, client := &stacks[0], &stacks[1]
	if err := server.ListenTCP4(&conns[0], port); err != nil {
		t.Fatal(err)
	}
	if err := client.DialTCP4(&conns[1], 50000, addrs[0], port); err != nil {
		t.Fatal(err)
	}
	var seq uint16
	for range 100 {
		shuttle(t, client, server, &seq)
		if conns[0].State() == tcp.StateEstablished && conns[1].State() == tcp.StateEstablished {
			break
		}
	}
	if conns[0].State() != tcp.StateEstablished || conns[1].State() != tcp.StateEstablished {
		t.Fatal("not connected:", conns[0].State(), conns[1].State())
	}
	payload := []byte("hello over NCM")
	if _, err := conns[1].Write(payload); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		shuttle(t, client, server, &seq)
		if conns[0].BufferedInput() == len(payload) {
			break
		}
	}
	got := make([]byte, len(payload))
	if _, err := conns[0].Read(got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read %q, %v", got, err)
	}
}
