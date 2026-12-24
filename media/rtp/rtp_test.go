package rtp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ntp"
)

func TestFrame(t *testing.T) {
	const fixed = "\x00\x60\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03" // First byte to be replaced.
	for _, test := range []struct {
		name    string
		first   byte
		rest    string // After the fixed header.
		want    string // Payload.
		wantErr error
	}{
		{name: "plain", first: 0x80, rest: "media", want: "media"},
		{name: "empty", first: 0x80},
		{name: "csrc", first: 0x82, rest: "AAAABBBBmedia", want: "media"},
		{name: "csrc only", first: 0x81, rest: "AAAA"},
		{name: "csrc cut", first: 0x82, rest: "AAAABBB", wantErr: lneto.ErrInvalidLengthField},
		{name: "extension", first: 0x90, rest: "\xbe\xde\x00\x01EEEEmedia", want: "media"},
		{name: "extension empty", first: 0x90, rest: "\xbe\xde\x00\x00media", want: "media"},
		{name: "extension header cut", first: 0x90, rest: "\xbe\xde\x00", wantErr: lneto.ErrInvalidLengthField},
		{name: "extension cut", first: 0x90, rest: "\xbe\xde\x00\x02EEEEEEE", wantErr: lneto.ErrInvalidLengthField},
		{name: "extension huge", first: 0x90, rest: "\xbe\xde\xff\xffEEEE", wantErr: lneto.ErrInvalidLengthField},
		{name: "padding", first: 0xa0, rest: "media\x00\x00\x03", want: "media"},
		{name: "padding only", first: 0xa0, rest: "\x00\x00\x00\x04"},
		{name: "padding zero", first: 0xa0, rest: "media\x00", wantErr: lneto.ErrInvalidLengthField},
		{name: "padding over header", first: 0xa0, rest: "media\x07", wantErr: lneto.ErrInvalidLengthField},
		{name: "padding absent", first: 0xa0, wantErr: lneto.ErrInvalidLengthField},
		{name: "all", first: 0xb1, rest: "AAAA\xbe\xde\x00\x01EEEEmedia\x01", want: "media"},
		{name: "padding over extension", first: 0xb1, rest: "AAAA\xbe\xde\x00\x01EEE\x09", wantErr: lneto.ErrInvalidLengthField},
		{name: "version 1", first: 0x40, rest: "media", wantErr: lneto.ErrInvalidField},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(fixed + test.rest)
			raw[0] = test.first
			frm, err := NewFrame(raw)
			if err != nil {
				t.Fatal(err)
			}
			var vld lneto.Validator
			frm.ValidateSize(&vld)
			if err = vld.ErrPop(); !errors.Is(err, test.wantErr) {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if err != nil {
				return
			}
			if got := string(frm.Payload()); got != test.want {
				t.Errorf("want payload %q, got %q", test.want, got)
			}
		})
	}
	for n := range SizeHeader {
		if _, err := NewFrame(make([]byte, n)); err != lneto.ErrTruncatedFrame {
			t.Errorf("want %v for %d bytes, got %v", lneto.ErrTruncatedFrame, n, err)
		}
	}
}

func TestControl(t *testing.T) {
	const (
		rr   = "\x80\xc9\x00\x01RRRR"
		sr   = "\x80\xc8\x00\x06SSSS\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05"
		sdes = "\x81\xca\x00\x02SSSS\x01\x01a\x00"
		bye  = "\x81\xcb\x00\x01SSSS"
	)
	for _, test := range []struct {
		name    string
		raw     string
		want    []ControlType
		wantErr error
	}{
		{name: "receiver report", raw: rr, want: []ControlType{ControlReceiverReport}},
		{name: "compound", raw: sr + sdes + bye, want: []ControlType{ControlSenderReport, ControlSourceDescription, ControlBye}},
		{name: "bye of none", raw: "\x80\xcb\x00\x00", want: []ControlType{ControlBye}},
		{name: "bye alone", raw: bye, want: []ControlType{ControlBye}},
		{name: "unknown type", raw: "\x81\xcd\x00\x00" + rr, want: []ControlType{205, ControlReceiverReport}},
		{name: "last padded", raw: rr + "\xa1\xcb\x00\x02SSSS\x00\x00\x00\x04", want: []ControlType{ControlReceiverReport, ControlBye}},
		{name: "empty", wantErr: lneto.ErrTruncatedFrame},
		{name: "header cut", raw: rr + "\x80\xcb\x00", wantErr: lneto.ErrTruncatedFrame},
		{name: "packet cut", raw: sr[:len(sr)-1], wantErr: lneto.ErrTruncatedFrame},
		{name: "version 1", raw: "\x40\xc9\x00\x01RRRR", wantErr: lneto.ErrInvalidField},
		{name: "sender report short", raw: "\x80\xc8\x00\x05SSSS\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04", wantErr: lneto.ErrInvalidLengthField},
		{name: "sender report lies on blocks", raw: "\x81" + sr[1:], wantErr: lneto.ErrInvalidLengthField},
		{name: "receiver report lies on blocks", raw: "\x9f" + rr[1:], wantErr: lneto.ErrInvalidLengthField},
		{name: "receiver report without sender", raw: "\x80\xc9\x00\x00", wantErr: lneto.ErrInvalidLengthField},
		{name: "bye lies on sources", raw: "\x82" + bye[1:], wantErr: lneto.ErrInvalidLengthField},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(test.raw)
			err := ValidateCompound(raw)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if err != nil {
				return
			}
			for i := 0; ; i++ {
				frm, n, err := NextControl(raw)
				if err == io.EOF && i == len(test.want) {
					break
				} else if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				} else if i >= len(test.want) || frm.Type() != test.want[i] {
					t.Fatalf("packet %d: unexpected type %d", i, frm.Type())
				}
				raw = raw[n:]
			}
		})
	}
}

func TestPutReceiverReport(t *testing.T) {
	block := ReportBlock{
		SSRC: 0x01020304, FractionLost: 5, CumulativeLost: -6, HighestSeq: 0x0708090a,
		Jitter: 0x0b0c0d0e, LastSR: 0x0f101112, DelaySinceSR: 0x13141516,
	}
	for _, test := range []struct {
		cname  string
		block  *ReportBlock
		wantN  int
		lostIs int32
	}{
		{cname: "a", wantN: 8 + 12},
		{cname: "ab", wantN: 8 + 16}, // Items end in a zero and then pad to 32 bits.
		{cname: "lneto", block: &block, wantN: 32 + 16},
		{cname: string(bytes.Repeat([]byte{'n'}, 255)), block: &block, wantN: 32 + 8 + 260},
	} {
		dst := bytes.Repeat([]byte{0xff}, test.wantN+1) // Dirty: padding must be written.
		for short := range test.wantN {
			if n, err := PutReceiverReport(dst[:short:short], 99, test.cname, test.block); err != lneto.ErrShortBuffer || n != 0 {
				t.Fatalf("want %v for %d bytes, got %d,%v", lneto.ErrShortBuffer, short, n, err)
			}
		}
		n, err := PutReceiverReport(dst[:test.wantN:test.wantN], 99, test.cname, test.block)
		if err != nil || n != test.wantN {
			t.Fatalf("want %d bytes, got %d,%v", test.wantN, n, err)
		} else if err = ValidateCompound(dst[:n]); err != nil {
			t.Fatal(err)
		}
		rr, n, _ := NextControl(dst[:n])
		if rr.Type() != ControlReceiverReport || rr.SSRC(0) != 99 {
			t.Errorf("bad report %d by %d", rr.Type(), rr.SSRC(0))
		}
		if test.block == nil && rr.Count() != 0 {
			t.Errorf("want no blocks, got %d", rr.Count())
		} else if test.block != nil && (rr.Count() != 1 || rr.ReportBlock(0) != *test.block) {
			t.Errorf("want block %+v, got %+v", *test.block, rr.ReportBlock(0))
		}
		sdes := string(dst[n:test.wantN])
		wantSDES := "\x00\x00\x00\x63\x01" + string([]byte{byte(len(test.cname))}) + test.cname + "\x00"
		if len(sdes) < 4+len(wantSDES) || sdes[4:4+len(wantSDES)] != wantSDES {
			t.Errorf("bad description %q", sdes)
		}
	}
}

const (
	senderA = 0xaaaa
	senderB = 0xbbbb
	toyType = 96
)

// toy is a payload format invented for tests: packets carry text to append to the unit. The text "!" is malformed
// and "-" has no media. It writes the number of packets lost as ~1.
type toy struct {
	params string // Opened with.
	buf    []byte
}

func (d *toy) Open(p *Params) error {
	if string(p.Fmtp) == "refuse" {
		return lneto.ErrUnsupported
	}
	d.params = fmt.Sprintf("%d %d %s %s", p.PayloadType, p.ClockRate, p.EncodingParams, p.Fmtp)
	return nil
}

func (d *toy) Depacketize(dst []byte, n int, pkt *Packet) (int, bool, error) {
	text := pkt.Payload
	switch string(text) {
	case "!":
		return 0, pkt.Marker, lneto.ErrInvalidField
	case "-":
		return n, pkt.Marker, nil
	}
	d.buf = d.buf[:0]
	if pkt.Lost > 0 {
		d.buf = append(d.buf, '~')
		d.buf = appendDecimal(d.buf, pkt.Lost)
	}
	d.buf = append(d.buf, text...)
	if len(d.buf) > len(dst)-n {
		return 0, false, lneto.ErrBufferFull
	}
	return n + copy(dst[n:], d.buf), pkt.Marker, nil
}

func appendDecimal(dst []byte, v uint16) []byte { // fmt would count in allocation tests.
	if v >= 10 {
		dst = appendDecimal(dst, v/10)
	}
	return append(dst, '0'+byte(v%10))
}

func toyConfig(numUnits, sizeUnit int) Config {
	cfg := Config{
		Formats: []Format{{Encoding: "toy", Depacketizer: &toy{buf: make([]byte, 0, 128)}}},
		SSRC:    99,
		CNAME:   "lneto",
	}
	for range numUnits {
		cfg.Units = append(cfg.Units, make([]byte, sizeUnit))
	}
	return cfg
}

const toySection = "m=video 0 RTP/AVP 96\r\na=rtpmap:96 TOY/90000\r\n"

// openToy readies r to receive toy format packets.
func openToy(r *Receiver, cfg Config) error {
	if err := r.Configure(cfg); err != nil {
		return err
	} else if err = r.Open(0); err != nil {
		return err
	}
	accepted, err := r.Offer([]byte(toySection))
	if err == nil && !accepted {
		err = errors.New("section not accepted")
	}
	return err
}

// packet is a packet of the sender to deliver. Text ending in '.' sets the marker.
type packet struct {
	seq  uint16
	ts   uint32
	text string
	ssrc uint32 // senderA if zero.
	typ  uint8  // toyType if zero.
	read bool   // Not a packet: the user calls NextUnit.
}

func (p packet) appendTo(dst []byte) []byte {
	start := len(dst)
	dst = append(dst, make([]byte, SizeHeader)...)
	frm, _ := NewFrame(dst[start:])
	text, marker := bytes.CutSuffix([]byte(p.text), []byte{'.'})
	if p.ssrc == 0 {
		p.ssrc = senderA
	}
	if p.typ == 0 {
		p.typ = toyType
	}
	frm.SetVersionFlags(Version, false, false, 0)
	frm.SetMarkerPayloadType(marker, p.typ)
	frm.SetSequenceNumber(p.seq)
	frm.SetTimestamp(p.ts)
	frm.SetSSRC(p.ssrc)
	return append(dst, text...)
}

func TestReceiverUnits(t *testing.T) {
	read := packet{read: true}
	for _, test := range []struct {
		name     string
		numUnits int // 8 if zero.
		sizeUnit int // 32 if zero.
		packets  []packet
		want     []string // Units as timestamp:text, followed by ? if damaged.
		stats    Stats
	}{
		{
			name:    "marker ends units",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 2, ts: 10, text: "b."}, {seq: 3, ts: 20, text: "c."}},
			want:    []string{"10:ab", "20:c"},
			stats:   Stats{PacketsReceived: 3, UnitsReceived: 2},
		},
		{
			name:    "timestamp ends units",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 2, ts: 10, text: "b"}, {seq: 3, ts: 20, text: "c"}},
			want:    []string{"10:ab"}, // Second may still grow.
			stats:   Stats{PacketsReceived: 3, UnitsReceived: 1},
		},
		{
			name:    "sequence wraps",
			packets: []packet{{seq: 65535, ts: math.MaxUint32, text: "a"}, {seq: 0, ts: math.MaxUint32, text: "b."}, {seq: 1, ts: 5, text: "c."}},
			want:    []string{"4294967295:ab", "5:c"},
			stats:   Stats{PacketsReceived: 3, UnitsReceived: 2},
		},
		{
			name:    "lost within unit",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 4, ts: 10, text: "b."}, {seq: 5, ts: 20, text: "c."}},
			want:    []string{"10:a~2b?", "20:c"},
			stats:   Stats{PacketsReceived: 3, PacketsLost: 2, UnitsReceived: 2, UnitsDamaged: 1},
		},
		{
			name:    "lost between complete units",
			packets: []packet{{seq: 1, ts: 10, text: "a."}, {seq: 3, ts: 20, text: "b."}},
			want:    []string{"10:a", "20:~1b?"},
			stats:   Stats{PacketsReceived: 2, PacketsLost: 1, UnitsReceived: 2, UnitsDamaged: 1},
		},
		{
			name:    "lost end of unit",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 3, ts: 20, text: "b."}, {seq: 4, ts: 30, text: "c."}},
			want:    []string{"10:a?", "20:~1b?", "30:c"},
			stats:   Stats{PacketsReceived: 3, PacketsLost: 1, UnitsReceived: 3, UnitsDamaged: 2},
		},
		{
			name:    "duplicate",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 1, ts: 10, text: "a"}, {seq: 2, ts: 10, text: "b."}, {seq: 2, ts: 10, text: "b."}},
			want:    []string{"10:ab"},
			stats:   Stats{PacketsReceived: 2, PacketsDropped: 2, UnitsReceived: 1},
		},
		{
			name:    "late",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 3, ts: 10, text: "c"}, {seq: 2, ts: 10, text: "b"}, {seq: 4, ts: 10, text: "d."}},
			want:    []string{"10:a~1cd?"},
			stats:   Stats{PacketsReceived: 3, PacketsLost: 1, PacketsDropped: 1, UnitsReceived: 1, UnitsDamaged: 1},
		},
		{
			name:    "other payload type",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 2, ts: 10, text: "x.", typ: 97}, {seq: 3, ts: 10, text: "b."}},
			want:    []string{"10:a~1b?"},
			stats:   Stats{PacketsReceived: 2, PacketsLost: 1, PacketsDropped: 1, UnitsReceived: 1, UnitsDamaged: 1},
		},
		{
			name: "stray senders",
			packets: []packet{
				{seq: 1, ts: 10, text: "a"}, {seq: 7, ts: 10, text: "x.", ssrc: senderB}, {seq: 2, ts: 10, text: "b"},
				{seq: 8, ts: 10, text: "x.", ssrc: senderB}, {seq: 3, ts: 10, text: "c."},
			},
			want:  []string{"10:abc"},
			stats: Stats{PacketsReceived: 3, PacketsDropped: 2, UnitsReceived: 1},
		},
		{
			name: "sender replaced",
			packets: []packet{
				{seq: 1, ts: 10, text: "a"}, {seq: 7, ts: 10, text: "x", ssrc: senderB}, {seq: 8, ts: 10, text: "y.", ssrc: senderB},
				{seq: 9, ts: 20, text: "z.", ssrc: senderB}, {seq: 2, ts: 10, text: "b."},
			},
			want:  []string{"10:a?", "10:~65535y?", "20:z"},
			stats: Stats{PacketsReceived: 3, PacketsDropped: 2, UnitsReceived: 3, UnitsDamaged: 2},
		},
		{
			name:    "sequence restarts",
			packets: []packet{{seq: 1, ts: 10, text: "a."}, {seq: 30000, ts: 20, text: "x."}, {seq: 30001, ts: 30, text: "b."}, {seq: 30002, ts: 40, text: "c."}},
			want:    []string{"10:a", "30:~65535b?", "40:c"},
			stats:   Stats{PacketsReceived: 3, PacketsDropped: 1, UnitsReceived: 3, UnitsDamaged: 1},
		},
		{
			name:    "malformed payload",
			packets: []packet{{seq: 1, ts: 10, text: "a"}, {seq: 2, ts: 10, text: "!"}, {seq: 3, ts: 10, text: "b."}, {seq: 4, ts: 20, text: "!."}, {seq: 5, ts: 30, text: "c."}},
			want:    []string{"10:ab?", "30:c"},
			stats:   Stats{PacketsReceived: 5, UnitsReceived: 2, UnitsDamaged: 1, UnitsDropped: 1},
		},
		{
			name:    "payload without media",
			packets: []packet{{seq: 1, ts: 10, text: "-."}, {seq: 2, ts: 20, text: "a."}},
			want:    []string{"20:a"},
			stats:   Stats{PacketsReceived: 2, UnitsReceived: 1},
		},
		{
			name:     "unit too large",
			sizeUnit: 4,
			packets:  []packet{{seq: 1, ts: 10, text: "abcd."}, {seq: 2, ts: 20, text: "abc"}, {seq: 3, ts: 20, text: "de"}, {seq: 4, ts: 20, text: "f."}, {seq: 5, ts: 30, text: "g."}},
			want:     []string{"10:abcd", "30:~2g"},
			stats:    Stats{PacketsReceived: 5, UnitsReceived: 2, UnitsDropped: 1},
		},
		{
			name:     "reader behind",
			numUnits: 2,
			packets: []packet{
				{seq: 1, ts: 10, text: "a."}, {seq: 2, ts: 20, text: "b."}, {seq: 3, ts: 30, text: "c"}, read, read,
				{seq: 4, ts: 30, text: "d."}, {seq: 5, ts: 40, text: "e."},
			},
			want:  []string{"10:a", "20:b", "40:~2e"}, // A unit missing its start is of no use, though a buffer freed up.
			stats: Stats{PacketsReceived: 5, UnitsReceived: 3, UnitsDropped: 1},
		},
		{
			name:     "reader holds last unit",
			numUnits: 2,
			packets: []packet{
				{seq: 1, ts: 10, text: "a."}, read, {seq: 2, ts: 20, text: "b."}, {seq: 3, ts: 30, text: "c."}, read, {seq: 4, ts: 40, text: "d."},
			},
			want:  []string{"10:a", "20:b", "40:~1d"},
			stats: Stats{PacketsReceived: 4, UnitsReceived: 3, UnitsDropped: 1},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.numUnits == 0 {
				test.numUnits = 8
			}
			if test.sizeUnit == 0 {
				test.sizeUnit = 32
			}
			var r Receiver
			if err := openToy(&r, toyConfig(test.numUnits, test.sizeUnit)); err != nil {
				t.Fatal(err)
			}
			var got []string
			readUnit := func() error {
				unit, err := r.NextUnit()
				if err == nil {
					got = append(got, unitString(unit))
				}
				return err
			}
			var drops uint32
			for i, pkt := range test.packets {
				if pkt.read {
					if err := readUnit(); err != nil {
						t.Fatalf("read at %d: %v", i, err)
					}
					continue
				}
				err := r.Demux(pkt.appendTo(nil), 0)
				if err == lneto.ErrPacketDrop {
					drops++
				} else if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				}
			}
			var err error
			for err == nil {
				err = readUnit()
			}
			if err != lneto.ErrExhausted {
				t.Errorf("want %v, got %v", lneto.ErrExhausted, err)
			}
			if fmt.Sprint(got) != fmt.Sprint(test.want) {
				t.Errorf("want units %q, got %q", test.want, got)
			}
			if stats := r.Stats(); stats != test.stats {
				t.Errorf("want stats %+v, got %+v", test.stats, stats)
			} else if drops != stats.PacketsDropped {
				t.Errorf("want %d drops told to the stack, got %d", stats.PacketsDropped, drops)
			}
		})
	}
}

func unitString(u Unit) string {
	s := fmt.Sprintf("%d:%s", u.Timestamp, u.Data)
	if u.Damaged {
		s += "?"
	}
	return s
}

const (
	wallSeconds = 0x11112222
	wallFrac    = 0x33334444
)

// appendSenderReport appends what a sender reports with.
func appendSenderReport(dst []byte, ssrc, rtpTime uint32) []byte {
	be32 := func(v uint32) { dst = append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }
	dst = append(dst, 0x80, byte(ControlSenderReport), 0, 6)
	be32(ssrc)
	be32(wallSeconds)
	be32(wallFrac)
	be32(rtpTime)
	be32(0)
	be32(0)
	return dst
}

func appendBye(dst []byte, ssrc uint32) []byte {
	return append(dst, 0x81, byte(ControlBye), 0, 1, byte(ssrc>>24), byte(ssrc>>16), byte(ssrc>>8), byte(ssrc))
}

func TestReceiverReports(t *testing.T) {
	const ms = 1_000_000 // Nanoseconds.
	type event struct {
		packet
		at     int64  // Nanoseconds.
		report uint32 // Sender report of this SSRC instead of a packet.
	}
	for _, test := range []struct {
		name   string
		events []event
		at     int64 // Time of the last report.
		want   ReportBlock
	}{
		{
			name:   "nothing received",
			events: []event{{report: senderA}},
		},
		{
			name:   "no loss",
			events: []event{{packet: packet{seq: 5}}, {packet: packet{seq: 6}}, {report: senderA}},
			want:   ReportBlock{SSRC: senderA, HighestSeq: 6, LastSR: 0x22223333},
		},
		{
			name:   "delay",
			events: []event{{packet: packet{seq: 5}}, {report: senderA, at: 1000 * ms}},
			at:     2500 * ms,
			want:   ReportBlock{SSRC: senderA, HighestSeq: 5, LastSR: 0x22223333, DelaySinceSR: 3 << 15},
		},
		{
			name:   "loss",
			events: []event{{packet: packet{seq: 1}}, {packet: packet{seq: 4}}, {report: senderA}},
			want:   ReportBlock{SSRC: senderA, HighestSeq: 4, FractionLost: 128, CumulativeLost: 2, LastSR: 0x22223333},
		},
		{
			name: "loss before last report",
			events: []event{
				{packet: packet{seq: 1}}, {packet: packet{seq: 4}}, {report: senderA}, {packet: packet{seq: 5}}, {report: senderA},
			},
			want: ReportBlock{SSRC: senderA, HighestSeq: 5, CumulativeLost: 2, LastSR: 0x22223333},
		},
		{
			name:   "duplicates",
			events: []event{{packet: packet{seq: 1}}, {packet: packet{seq: 1}}, {packet: packet{seq: 1}}, {report: senderA}},
			want:   ReportBlock{SSRC: senderA, HighestSeq: 1, CumulativeLost: -2, LastSR: 0x22223333},
		},
		{
			name:   "sequence wraps",
			events: []event{{packet: packet{seq: 65535}}, {packet: packet{seq: 1}}, {packet: packet{seq: 0}}, {report: senderA}},
			want:   ReportBlock{SSRC: senderA, HighestSeq: 0x10001, LastSR: 0x22223333},
		},
		{
			name: "jitter", // RFC 3550 A.8: 20ms late at 90kHz is 1800 ticks, a sixteenth of which is added.
			events: []event{
				{packet: packet{seq: 1, ts: 0}}, {packet: packet{seq: 2, ts: 9000}, at: 100 * ms},
				{packet: packet{seq: 3, ts: 18000}, at: 220 * ms}, {report: senderA, at: 220 * ms},
			},
			at:   220 * ms,
			want: ReportBlock{SSRC: senderA, HighestSeq: 3, Jitter: 112, LastSR: 0x22223333},
		},
		{
			name: "other sender's report",
			events: []event{
				{packet: packet{seq: 1}}, {report: senderA}, {report: senderB, at: 1000 * ms},
			},
			at:   1000 * ms,
			want: ReportBlock{SSRC: senderA, HighestSeq: 1, LastSR: 0x22223333, DelaySinceSR: 1 << 16},
		},
		{
			name: "sender replaced",
			events: []event{
				{packet: packet{seq: 1}}, {report: senderA}, {packet: packet{seq: 7, ssrc: senderB}}, {packet: packet{seq: 8, ssrc: senderB}}, {report: senderA},
			},
			want: ReportBlock{SSRC: senderB, HighestSeq: 8},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var now int64
			cfg := toyConfig(2, 32)
			cfg.Nanotime = func() int64 { return now }
			var r Receiver
			if err := openToy(&r, cfg); err != nil {
				t.Fatal(err)
			}
			var buf [64]byte
			var n int
			control := r.Control()
			for i, ev := range test.events {
				var err error
				now = ev.at
				if ev.report != 0 {
					err = control.Demux(appendSenderReport(nil, ev.report, 1234), 0)
					now = test.at
					if got, err := control.Encapsulate(buf[:], -1, 0); err != nil {
						t.Fatalf("event %d: %v", i, err)
					} else if got > 0 {
						n = got
					}
				} else {
					err = r.Demux(ev.appendTo(nil), 0)
				}
				if err != nil && err != lneto.ErrPacketDrop {
					t.Fatalf("event %d: %v", i, err)
				}
			}
			if err := ValidateCompound(buf[:n]); err != nil {
				t.Fatal(err)
			}
			rr, _, _ := NextControl(buf[:n])
			if rr.SSRC(0) != cfg.SSRC {
				t.Errorf("want report by %d, got %d", cfg.SSRC, rr.SSRC(0))
			}
			var got ReportBlock
			if rr.Count() > 0 {
				got = rr.ReportBlock(0)
			}
			if got != test.want {
				t.Errorf("want %+v, got %+v", test.want, got)
			}
			if n, err := control.Encapsulate(buf[:], -1, 0); n != 0 || err != nil {
				t.Errorf("want nothing owed, got %d,%v", n, err)
			}
		})
	}
}

func TestReceiverSenderTime(t *testing.T) {
	var r Receiver
	if err := openToy(&r, toyConfig(2, 32)); err != nil {
		t.Fatal(err)
	}
	check := func(when string, wantOK bool) {
		t.Helper()
		wall, ts, ok := r.SenderTime()
		if ok != wantOK {
			t.Errorf("%s: want ok=%v", when, wantOK)
		} else if ok && (ts != 1234 || wall != ntp.TimestampFromUint64(wallSeconds<<32|wallFrac)) {
			t.Errorf("%s: got %v,%d", when, wall, ts)
		}
	}
	check("opened", false)
	control := r.Control()
	if err := control.Demux(appendSenderReport(nil, senderA, 1234), 0); err != nil {
		t.Fatal(err)
	}
	check("before media", true)
	r.Demux(packet{seq: 1, ssrc: senderB}.appendTo(nil), 0)
	check("media of another sender", false)
	control.Demux(appendSenderReport(nil, senderB, 1234), 0)
	control.Demux(appendSenderReport(nil, senderA, 4321), 0)
	check("report of sender", true)
	if err := r.Open(0); err != nil {
		t.Fatal(err)
	}
	check("reopened", false)
}

func TestReceiverBye(t *testing.T) {
	var r Receiver
	if err := openToy(&r, toyConfig(3, 32)); err != nil {
		t.Fatal(err)
	}
	control := r.Control()
	for i, test := range []struct {
		packet packet
		bye    uint32 // Of this sender instead of a packet.
		want   string // Unit read after.
		err    error
	}{
		{packet: packet{seq: 1, ts: 10, text: "a"}, err: lneto.ErrExhausted},
		{bye: senderB, err: lneto.ErrExhausted},
		{bye: senderA, want: "10:a"}, // No more of it can arrive.
		{bye: senderA, err: io.EOF},
		{packet: packet{seq: 2, ts: 20, text: "b."}, want: "20:b"}, // As after PAUSE and PLAY.
		{bye: senderA, err: io.EOF},
		{packet: packet{seq: 90, ts: 5, text: "c.", ssrc: senderB}, want: "5:~65535c?"}, // Nobody else it could be.
		{packet: packet{seq: 91, ts: 6, text: "d.", ssrc: senderB}, want: "6:d"},
	} {
		var err error
		if test.bye != 0 {
			err = control.Demux(appendBye(nil, test.bye), 0)
		} else {
			err = r.Demux(test.packet.appendTo(nil), 0)
		}
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		unit, err := r.NextUnit()
		if err != test.err {
			t.Errorf("step %d: want error %v, got %v", i, test.err, err)
		} else if err == nil && unitString(unit) != test.want {
			t.Errorf("step %d: want %q, got %q", i, test.want, unitString(unit))
		}
	}
}

func TestReceiverOffer(t *testing.T) {
	for _, test := range []struct {
		name    string
		section string
		want    string // Encoding and what its Depacketizer was opened with. Empty if not accepted.
		wantErr error
	}{
		{name: "one", section: toySection, want: "toy: 96 90000  "},
		{name: "params", section: "m=audio 0 RTP/AVP 97\r\na=rtpmap:97 toy/8000/2\r\na=fmtp:96 x=1\r\na=fmtp:97 y=2;z\r\n", want: "toy: 97 8000 2 y=2;z"},
		{name: "fmtp first", section: "m=video 0 RTP/AVP 97\r\na=fmtp:97 y=2\r\na=rtpmap:97 toy/8000\r\n", want: "toy: 97 8000  y=2"},
		{name: "our preference", section: "m=video 0 RTP/AVP 98 97\r\na=rtpmap:98 other/1\r\na=rtpmap:97 toy/2\r\n", want: "toy: 97 2  "},
		{name: "second preference", section: "m=video 0 RTP/AVP 98\r\na=rtpmap:98 other/1\r\n", want: "other: 98 1  "},
		{name: "refused then other", section: "m=video 0 RTP/AVP 96 98\r\na=rtpmap:96 toy/1\r\na=fmtp:96 refuse\r\na=rtpmap:98 other/1\r\n", want: "other: 98 1  "},
		{name: "refused then same", section: "m=video 0 RTP/AVP 96 98\r\na=rtpmap:96 toy/1\r\na=fmtp:96 refuse\r\na=rtpmap:98 toy/2\r\n", want: "toy: 98 2  "},
		{name: "refused", section: "m=video 0 RTP/AVP 96\r\na=rtpmap:96 toy/1\r\na=fmtp:96 refuse\r\n", wantErr: lneto.ErrUnsupported},
		{name: "static", section: "m=video 0 RTP/AVP 26\r\n", want: "JPEG: 26 90000  "},
		{name: "static with fmtp", section: "m=video 0 RTP/AVP 26\r\na=fmtp:26 q=1\r\n", want: "JPEG: 26 90000  q=1"},
		{name: "static remapped", section: "m=video 0 RTP/AVP 26\r\na=rtpmap:26 toy/5\r\n", want: "toy: 26 5  "},
		{name: "unlisted", section: "m=video 0 RTP/AVP 97\r\na=rtpmap:96 toy/1\r\n"},
		{name: "unknown", section: "m=video 0 RTP/AVP 96\r\na=rtpmap:96 vnd/1\r\n"},
		{name: "unmapped", section: "m=video 0 RTP/AVP 96\r\n"},
		{name: "feedback profile", section: "m=video 0 RTP/AVPF 96\r\na=rtpmap:96 toy/1\r\n", want: "toy: 96 1  "},
		{name: "over tcp", section: "m=video 0 RTP/AVP/TCP 96\r\na=rtpmap:96 toy/1\r\n", want: "toy: 96 1  "},
		{name: "encrypted", section: "m=video 0 RTP/SAVP 96\r\na=rtpmap:96 toy/1\r\n"},
		{name: "not RTP", section: "m=text 0 TCP/HTTP 96\r\na=rtpmap:96 toy/1\r\n"},
		{name: "empty", wantErr: lneto.ErrInvalidField},
		{name: "no media line", section: "a=rtpmap:96 toy/1\r\n", wantErr: lneto.ErrInvalidField},
		{name: "bad rtpmap", section: "m=video 0 RTP/AVP 96\r\na=rtpmap:96 toy\r\n", wantErr: lneto.ErrInvalidField},
		{name: "bad line", section: "m=video 0 RTP/AVP 96\r\na=rtpmap:96 toy/1\r\n?\r\n", wantErr: lneto.ErrInvalidField},
	} {
		t.Run(test.name, func(t *testing.T) {
			var wanted, other, jpeg toy
			cfg := toyConfig(2, 32)
			cfg.Formats = []Format{{"toy", &wanted}, {"other", &other}, {"JPEG", &jpeg}}
			var r Receiver
			if err := r.Configure(cfg); err != nil {
				t.Fatal(err)
			} else if err = r.Open(0); err != nil {
				t.Fatal(err)
			}
			accepted, err := r.Offer([]byte(test.section))
			if !errors.Is(err, test.wantErr) || accepted != (test.want != "") {
				t.Fatalf("want accepted=%v with error %v, got %v,%v", test.want != "", test.wantErr, accepted, err)
			} else if !accepted {
				if r.Encoding() != "" || r.ClockRate() != 0 {
					t.Error("stream described though not accepted")
				}
				return
			}
			got := r.Encoding() + ": "
			switch r.Encoding() {
			case "toy":
				got += wanted.params
			case "other":
				got += other.params
			case "JPEG":
				got += jpeg.params
			}
			if got != test.want {
				t.Errorf("want %q, got %q", test.want, got)
			}
			if accepted, err = r.Offer([]byte(toySection)); accepted || err != nil {
				t.Errorf("want second section not accepted, got %v,%v", accepted, err)
			}
		})
	}
}

func TestReceiverLifecycle(t *testing.T) {
	media := packet{seq: 1, ts: 10, text: "a."}.appendTo(nil)
	var buf [64]byte
	open := func(port uint16) func(r *Receiver) error {
		return func(r *Receiver) error { return r.Open(port) }
	}
	configure := func(modify func(cfg *Config)) func(r *Receiver) error {
		return func(r *Receiver) error {
			cfg := toyConfig(2, 32)
			modify(&cfg)
			return r.Configure(cfg)
		}
	}
	demux := func(r *Receiver) error { return r.Demux(media, 0) }
	demuxControl := func(r *Receiver) error { return r.Control().Demux(appendBye(nil, senderA), 0) }
	encapsulate := func(r *Receiver) error { _, err := r.Encapsulate(buf[:], -1, 0); return err }
	encapsulateControl := func(r *Receiver) error { _, err := r.Control().Encapsulate(buf[:], -1, 0); return err }
	next := func(r *Receiver) error { _, err := r.NextUnit(); return err }
	abort := func(r *Receiver) error { r.Abort(); return nil }
	offer := func(r *Receiver) error { _, err := r.Offer([]byte(toySection)); return err }
	ports := func(media, control uint16) func(r *Receiver) error {
		return func(r *Receiver) error {
			if r.LocalPort() != media || r.Control().LocalPort() != control {
				return fmt.Errorf("got ports %d,%d", r.LocalPort(), r.Control().LocalPort())
			}
			return nil
		}
	}
	var r Receiver
	for i, test := range []struct {
		op   func(r *Receiver) error
		want error
	}{
		{open(0), lneto.ErrInvalidConfig},
		{demux, errClosed}, {demuxControl, errClosed}, {encapsulate, errClosed}, {encapsulateControl, errClosed}, {next, errClosed}, {offer, errClosed},
		{abort, nil},
		{configure(func(cfg *Config) { cfg.Formats = nil }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) { cfg.Formats[0].Encoding = "" }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) { cfg.Formats[0].Depacketizer = nil }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) { cfg.Units = cfg.Units[:1] }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) { cfg.Units[1] = nil }), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) { cfg.CNAME = "" }), lneto.ErrInvalidConfig},
		{open(0), lneto.ErrInvalidConfig},
		{configure(func(cfg *Config) {}), nil},
		{demux, errClosed},
		{open(5001), lneto.ErrInvalidConfig}, // RTP ports are even.
		{next, errClosed},
		{open(5000), nil}, {ports(5000, 5001), nil},
		{demux, lneto.ErrPacketDrop}, {encapsulate, nil}, {encapsulateControl, nil}, {next, lneto.ErrExhausted},
		{offer, nil}, {demux, nil}, {next, nil}, {next, lneto.ErrExhausted},
		{demuxControl, nil}, {next, io.EOF},
		{open(0), nil}, {ports(0, 0), nil}, // Fresh stream.
		{next, lneto.ErrExhausted}, {demux, lneto.ErrPacketDrop},
		{offer, nil}, {demux, nil}, {abort, nil},
		{next, errClosed}, {demux, errClosed}, {offer, errClosed},
		{open(0), nil}, {offer, nil}, {demux, nil}, {next, nil},
		{configure(func(cfg *Config) {}), nil}, {next, errClosed},
	} {
		if err := test.op(&r); !errors.Is(err, test.want) {
			t.Fatalf("step %d: want %v, got %v", i, test.want, err)
		}
	}
}

func TestReceiverConnectionID(t *testing.T) {
	var r Receiver
	if err := openToy(&r, toyConfig(2, 32)); err != nil {
		t.Fatal(err)
	}
	id := r.ConnectionID()
	if r.Control().ConnectionID() != id {
		t.Error("want both nodes to end together")
	}
	for _, test := range []struct {
		name string
		op   func() error
	}{
		{"open", func() error { return r.Open(0) }},
		{"abort", func() error { r.Abort(); return nil }},
		{"configure", func() error { return r.Configure(toyConfig(2, 32)) }},
	} {
		before := id.Load()
		if err := test.op(); err != nil {
			t.Fatal(err)
		} else if id.Load() == before {
			t.Errorf("%s did not end the connection", test.name)
		}
	}
}

func TestReceiverDemuxMalformed(t *testing.T) {
	var r Receiver
	if err := openToy(&r, toyConfig(2, 32)); err != nil {
		t.Fatal(err)
	}
	media := packet{seq: 1, text: "a."}.appendTo(nil)
	for _, test := range []struct {
		name    string
		raw     []byte
		control bool
		want    error
	}{
		{name: "empty", want: lneto.ErrTruncatedFrame},
		{name: "cut", raw: media[:11], want: lneto.ErrTruncatedFrame},
		{name: "control empty", control: true, want: lneto.ErrTruncatedFrame},
		{name: "control cut", raw: appendSenderReport(nil, senderA, 0)[:27], control: true, want: lneto.ErrTruncatedFrame},
		{name: "control half good", raw: append(appendBye(nil, senderA), 0), control: true, want: lneto.ErrTruncatedFrame},
	} {
		node := lneto.StackNode(&r)
		if test.control {
			node = r.Control()
		}
		const offset = 3
		if err := node.Demux(append(make([]byte, offset), test.raw...), offset); err != test.want {
			t.Errorf("%s: want %v, got %v", test.name, test.want, err)
		}
	}
	if _, err := r.NextUnit(); err != lneto.ErrExhausted {
		t.Errorf("want malformed packets ignored, got %v", err)
	}
}

func TestReceiverAllocs(t *testing.T) {
	skipTinyGo(t)
	var r Receiver
	cfg := toyConfig(2, 32)
	cfg.Nanotime = func() int64 { return 1 }
	if err := openToy(&r, cfg); err != nil {
		t.Fatal(err)
	}
	pkt := packet{text: "media."}
	var sendBuf [64]byte
	raw := pkt.appendTo(nil)
	report := appendSenderReport(nil, senderA, 0)
	frm, _ := NewFrame(raw)
	var seq uint16
	var failure error
	allocs := testing.AllocsPerRun(100, func() {
		seq++
		frm.SetSequenceNumber(seq)
		frm.SetTimestamp(uint32(seq))
		control := r.Control()
		err := r.Demux(raw, 0)
		_, err2 := r.NextUnit()
		err3 := control.Demux(report, 0)
		_, err4 := control.Encapsulate(sendBuf[:], -1, 0)
		if failure == nil {
			failure = errors.Join(err, err2, err3, err4)
		}
	})
	if failure != nil {
		t.Fatal(failure)
	} else if allocs != 0 {
		t.Errorf("want no allocations, got %v", allocs)
	}
}

// FuzzReceiver reads data as packets: a byte of which the top bit picks the control node and the rest is the length.
func FuzzReceiver(f *testing.F) {
	add := func(control bool, packets ...[]byte) (data []byte) {
		for _, pkt := range packets {
			size := byte(len(pkt))
			if control {
				size |= 0x80
			}
			data = append(append(data, size), pkt...)
		}
		return data
	}
	media := add(false, packet{seq: 1, ts: 1, text: "ab"}.appendTo(nil), packet{seq: 2, ts: 1, text: "c."}.appendTo(nil), packet{seq: 4, ts: 2, text: "d"}.appendTo(nil))
	f.Add(media)
	f.Add(append(media, add(true, appendSenderReport(nil, senderA, 1), appendBye(nil, senderA))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		const sizeUnit = 16
		var r Receiver
		if err := openToy(&r, toyConfig(2, sizeUnit)); err != nil {
			t.Fatal(err)
		}
		var units uint32
		var report [48]byte
		control := r.Control()
		for len(data) > 0 {
			size := int(data[0] & 0x7f)
			node := lneto.StackNode(&r)
			if data[0]&0x80 != 0 {
				node = control
			}
			data = data[1:]
			size = min(size, len(data))
			raw := data[:size:size]
			data = data[size:]
			node.Demux(raw, 0)
			n, err := control.Encapsulate(report[:], -1, 0)
			if err != nil {
				t.Fatal(err)
			} else if n > 0 && ValidateCompound(report[:n]) != nil {
				t.Fatalf("sent malformed report %x", report[:n])
			}
			if size&1 != 0 {
				continue // Fall behind.
			}
			unit, err := r.NextUnit()
			if err == nil {
				units++
				if len(unit.Data) == 0 || len(unit.Data) > sizeUnit {
					t.Fatalf("unit of %d bytes", len(unit.Data))
				}
			} else if err != lneto.ErrExhausted && err != io.EOF {
				t.Fatal(err)
			}
		}
		for {
			_, err := r.NextUnit()
			if err != nil {
				break
			}
			units++
		}
		if stats := r.Stats(); stats.UnitsReceived != units || stats.UnitsDamaged > units {
			t.Fatalf("read %d units, got %+v", units, stats)
		}
	})
}
