package rtp

import (
	"io"
	"math"
	"net"
	"sync/atomic"
	"unsafe"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/media/sdp"
	"github.com/soypat/lneto/ntp"
)

var _ lneto.StackNode = (*Receiver)(nil) // Compile time check of interface implementation.

// noSlot is the slot of a unit being dropped.
const noSlot = 255

// Receiver receives a RTP stream and reports on its reception. It is the non-blocking building block of [Conn],
// as [udp.Mux] is of udp.Conn, and is not safe for concurrent use.
//
// Receiver is the [lneto.StackNode] of RTP packets and [Receiver.Control] that of RTCP packets.
type Receiver struct {
	connID  atomic.Uint32
	vld     lneto.Validator
	formats []Format
	slots   [][]byte // Config.Units.
	// units completed, oldest first. A slot used neither by these nor cur is free.
	units  []unit
	cur    unit // Being built if active. Follows units.
	pkt    Packet
	params Params // Of the stream accepted, less its slices.
	src    source
	stats  Stats

	nanotime func() int64
	cname    string
	ssrc     uint32
	lport    uint16
	// skipped counts packets of dropped units, which the Depacketizer is yet to know it missed.
	skipped uint16
	format  uint8 // 1 plus index into formats of the one accepted, else 0.
	open    bool
	active  bool // cur is being built.
	held    bool // units[0] was returned by NextUnit.
	owed    bool // A report.
}

// unit is a [Unit] in memory.
type unit struct {
	length    int
	timestamp uint32
	slot      uint8 // Index into slots or noSlot.
	damaged   bool
}

// Configure sets the memory and formats of r. It ends the current stream. Needs Open after to receive.
func (r *Receiver) Configure(cfg Config) error {
	r.Abort()
	if err := cfg.validate(); err != nil {
		return err
	}
	r.formats = append(r.formats[:0], cfg.Formats...)
	r.slots = append(r.slots[:0], cfg.Units...)
	internal.SliceReuse(&r.units, len(cfg.Units))
	r.nanotime = cfg.Nanotime
	r.cname = cfg.CNAME
	r.ssrc = cfg.SSRC
	return nil
}

// Open readies r for a new stream, discarding the previous one. localPort is the UDP port RTP arrives at,
// even as RTCP arrives at the next one, or 0 if another protocol carries packets to r, i.e. RTSP.
func (r *Receiver) Open(localPort uint16) error {
	r.Abort()
	if len(r.slots) == 0 || localPort&1 != 0 {
		return lneto.ErrInvalidConfig
	}
	r.src = source{}
	r.stats = Stats{}
	r.lport = localPort
	r.skipped = 0
	r.open = true
	return nil
}

// Abort ends the stream, discarding its units.
func (r *Receiver) Abort() {
	r.connID.Add(1)
	r.units = r.units[:0]
	r.format = 0
	r.params = Params{}
	r.open, r.active, r.held, r.owed = false, false, false, false
}

// Offer offers an SDP media section, as returned by [sdp.NextMedia], to an open r. It accepts the first of its
// Formats the section lists and whose Depacketizer opens. Packets of it are received from then on.
// An error explains a section not accepted: malformed or refused by a Depacketizer.
// An r which accepted a section accepts no other until reopened.
func (r *Receiver) Offer(section []byte) (accepted bool, err error) {
	if !r.open {
		return false, net.ErrClosed
	} else if r.format != 0 {
		return false, nil
	}
	proto, payloadTypes, err := parseSection(section)
	if err != nil {
		return false, err
	}
	switch b2s(proto) {
	case "RTP/AVP", "RTP/AVPF", "RTP/AVP/TCP", "RTP/AVP/UDP":
	default:
		return false, nil // Not RTP or encrypted.
	}
	for i := range r.formats {
		accepted, refusal := r.openFormat(&r.formats[i], section, payloadTypes)
		if accepted {
			r.format = uint8(i) + 1
			return true, nil
		} else if refusal != nil {
			err = refusal
		}
	}
	return false, err
}

// openFormat opens f with the first of the section's streams it does not refuse.
func (r *Receiver) openFormat(f *Format, section, payloadTypes []byte) (accepted bool, refusal error) {
	for rest := section; ; {
		pt, encoding, clockRate, params, n := nextRTPMap(rest)
		if n == 0 {
			break
		}
		rest = rest[n:]
		if internal.EqualFoldASCII(b2s(encoding), f.Encoding) && hasPayloadType(payloadTypes, pt) {
			refusal = r.openStream(f, section, Params{PayloadType: pt, ClockRate: clockRate, EncodingParams: params})
			if refusal == nil {
				return true, nil
			}
		}
	}
	for rest := payloadTypes; ; {
		pt, n, err := sdp.NextFormat(rest)
		if err != nil {
			return false, refusal
		}
		rest = rest[n:]
		encoding, clockRate, ok := StaticEncoding(pt)
		if ok && internal.EqualFoldASCII(encoding, f.Encoding) && !hasRTPMap(section, pt) {
			refusal = r.openStream(f, section, Params{PayloadType: pt, ClockRate: clockRate})
			if refusal == nil {
				return true, nil
			}
		}
	}
}

// openStream opens f with a stream of the section.
func (r *Receiver) openStream(f *Format, section []byte, p Params) error {
	p.Fmtp = findFmtp(section, p.PayloadType)
	r.params = p
	err := f.Depacketizer.Open(&r.params)
	r.params = Params{PayloadType: p.PayloadType, ClockRate: p.ClockRate}
	if err != nil {
		r.params = Params{}
	}
	return err
}

// Encoding returns the [Format.Encoding] accepted by [Receiver.Offer], "" if none.
func (r *Receiver) Encoding() string {
	if r.format == 0 {
		return ""
	}
	return r.formats[r.format-1].Encoding
}

// ClockRate returns the frequency of timestamps in Hertz, 0 until [Receiver.Offer] accepts.
func (r *Receiver) ClockRate() uint32 { return r.params.ClockRate }

// NextUnit returns the oldest complete unit, which is valid until the next call or r is opened or configured. Errors:
//   - [lneto.ErrExhausted] if no unit is ready.
//   - [io.EOF] if none is ready and the sender left. It may return, i.e. after it was paused.
//   - [net.ErrClosed] if r is not open.
func (r *Receiver) NextUnit() (Unit, error) {
	if !r.open {
		return Unit{}, net.ErrClosed
	}
	if r.held {
		internal.SliceDequeueFront(&r.units)
		r.held = false
	}
	if len(r.units) == 0 {
		if r.src.bye {
			return Unit{}, io.EOF
		}
		return Unit{}, lneto.ErrExhausted
	}
	r.held = true
	u := r.units[0]
	return Unit{Data: r.slots[u.slot][:u.length:u.length], Timestamp: u.timestamp, Damaged: u.damaged}, nil
}

// SenderTime returns the wall clock of the last sender report and the timestamp of the same instant.
// It relates timestamps of streams of one sender, i.e. audio and video. ok is false before the first report.
func (r *Receiver) SenderTime() (wall ntp.Timestamp, timestamp uint32, ok bool) {
	return r.src.report()
}

// Stats returns counters of the current stream, or the last one if r is closed.
func (r *Receiver) Stats() Stats { return r.stats }

// LocalPort implements [lneto.StackNode]. Returns the port of [Receiver.Open].
func (r *Receiver) LocalPort() uint16 { return r.lport }

// Protocol implements [lneto.StackNode].
func (r *Receiver) Protocol() uint64 { return 0 }

// ConnectionID implements [lneto.StackNode]. It changes when the stream ends.
func (r *Receiver) ConnectionID() *atomic.Uint32 { return &r.connID }

// Encapsulate implements [lneto.StackNode]. It writes nothing: a receiver sends no media.
func (r *Receiver) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	if !r.open {
		return 0, net.ErrClosed
	}
	return 0, nil
}

// Demux implements [lneto.StackNode]. It receives the RTP packet at carrierData[frameOffset:].
// Returns [lneto.ErrPacketDrop] for packets not of the stream, late or duplicate.
func (r *Receiver) Demux(carrierData []byte, frameOffset int) error {
	if !r.open {
		return net.ErrClosed
	}
	frm, err := NewFrame(carrierData[frameOffset:])
	if err != nil {
		return err
	}
	frm.ValidateSize(&r.vld)
	if r.vld.HasError() {
		return r.vld.ErrPop()
	}
	marker, payloadType := frm.MarkerPayloadType()
	if r.format == 0 || payloadType != r.params.PayloadType {
		r.stats.PacketsDropped++
		return lneto.ErrPacketDrop
	}
	lost, ok := r.src.receive(frm.SSRC(), frm.SequenceNumber())
	if !ok {
		r.stats.PacketsDropped++
		return lneto.ErrPacketDrop
	}
	timestamp := frm.Timestamp()
	if r.nanotime != nil {
		r.src.time(r.nanotime(), timestamp, r.params.ClockRate)
	}
	r.stats.PacketsReceived++
	if lost != lostUnknown {
		r.stats.PacketsLost += uint32(lost)
	}
	if r.active && (timestamp != r.cur.timestamp || lost == lostUnknown) {
		r.cur.damaged = r.cur.damaged || lost > 0 // May have been its last ones.
		r.finishUnit()
	}
	if !r.active {
		r.startUnit(timestamp)
	}
	r.cur.damaged = r.cur.damaged || lost > 0
	r.depacketize(frm.Payload(), timestamp, lost, marker)
	return nil
}

// depacketize hands a packet to the Depacketizer to build the current unit.
func (r *Receiver) depacketize(payload []byte, timestamp uint32, lost uint16, marker bool) {
	r.skip(lost)
	if r.cur.slot == noSlot {
		r.skip(1)
		return
	}
	r.pkt = Packet{Payload: payload, Timestamp: timestamp, Lost: r.skipped, Marker: marker}
	dst := r.slots[r.cur.slot]
	length, done, err := r.formats[r.format-1].Depacketizer.Depacketize(dst, r.cur.length, &r.pkt)
	r.pkt.Payload = nil
	r.skipped = 0
	switch {
	case err == lneto.ErrBufferFull:
		r.cur.slot = noSlot
		r.stats.UnitsDropped++
		r.skip(1)
		return // The rest of its packets are dropped too.
	case err != nil:
		r.cur.damaged = true
	case length < 0 || length > len(dst):
		panic("rtp: Depacketizer returned unit length out of bounds")
	default:
		r.cur.length = length
	}
	if done {
		r.finishUnit()
	}
}

// skip counts packets the Depacketizer misses.
func (r *Receiver) skip(n uint16) {
	r.skipped = uint16(min(uint32(r.skipped)+uint32(n), math.MaxUint16))
}

// startUnit begins a unit in a free slot. Without one the unit is dropped, as completed ones are not overwritten.
func (r *Receiver) startUnit(timestamp uint32) {
	r.active = true
	r.cur = unit{timestamp: timestamp, slot: noSlot}
	var used internal.ByteSet
	for i := range r.units {
		used.AddByte(r.units[i].slot)
	}
	for i := range r.slots {
		if used[i>>5]&(1<<(i&31)) == 0 {
			r.cur.slot = uint8(i)
			return
		}
	}
	r.stats.UnitsDropped++
}

// finishUnit queues the current unit for the user.
func (r *Receiver) finishUnit() {
	r.active = false
	if r.cur.slot == noSlot {
		return // Already counted.
	} else if r.cur.length == 0 {
		if r.cur.damaged {
			r.stats.UnitsDropped++
		}
		return
	}
	r.stats.UnitsReceived++
	if r.cur.damaged {
		r.stats.UnitsDamaged++
	}
	r.units = append(r.units, r.cur) // Never grows: each has a slot of its own.
}

// Control returns the node of RTCP packets. Its LocalPort is r's plus one. It owes a report for each one received.
func (r *Receiver) Control() lneto.StackNode { return receiverControl{r} }

// receiverControl is a Receiver's RTCP side. It is a lone pointer, so it does not allocate as an interface.
type receiverControl struct{ r *Receiver }

func (c receiverControl) LocalPort() uint16            { return controlPort(c.r.LocalPort()) }
func (c receiverControl) Protocol() uint64             { return c.r.Protocol() }
func (c receiverControl) ConnectionID() *atomic.Uint32 { return c.r.ConnectionID() }

// controlPort returns the port of RTCP given RTP's.
func controlPort(media uint16) uint16 {
	if media == 0 {
		return 0
	}
	return media + 1
}

// Encapsulate writes the report owed.
func (c receiverControl) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	r := c.r
	if !r.open {
		return 0, net.ErrClosed
	} else if !r.owed {
		return 0, nil
	}
	r.owed = false // Even on error: the next sender report asks for another.
	if !r.src.synced {
		return PutReceiverReport(carrierData[offsetToFrame:], r.ssrc, r.cname, nil)
	}
	block := r.src.reportBlock(r.now())
	return PutReceiverReport(carrierData[offsetToFrame:], r.ssrc, r.cname, &block)
}

// Demux receives the compound RTCP packet at carrierData[frameOffset:].
func (c receiverControl) Demux(carrierData []byte, frameOffset int) error {
	r := c.r
	if !r.open {
		return net.ErrClosed
	}
	compound := carrierData[frameOffset:]
	if err := ValidateCompound(compound); err != nil {
		return err
	}
	for {
		frm, n, err := NextControl(compound)
		if err != nil {
			return nil // io.EOF, since it was validated.
		}
		compound = compound[n:]
		switch frm.Type() {
		case ControlSenderReport:
			wall, rtpTime := frm.SenderTime()
			r.src.receiveReport(r.now(), frm.SSRC(0), wall, rtpTime)
			r.owed = true
		case ControlBye:
			for i := range frm.Count() {
				if r.src.synced && frm.SSRC(i) == r.src.ssrc {
					r.src.bye = true
					if r.active {
						r.finishUnit()
					}
				}
			}
		}
	}
}

func (r *Receiver) now() int64 {
	if r.nanotime == nil {
		return 0
	}
	return r.nanotime()
}

// parseSection parses a media section's m= line. All of the section's lines are valid if err is nil.
func parseSection(section []byte) (proto, payloadTypes []byte, err error) {
	typ, value, n, err := sdp.NextLine(section)
	if err != nil || typ != 'm' {
		return nil, nil, lneto.ErrInvalidField
	}
	_, _, proto, payloadTypes, err = sdp.ParseMedia(value)
	for section = section[n:]; err == nil; section = section[n:] {
		typ, value, n, err = sdp.NextLine(section)
		if err != nil || typ != 'a' {
			continue
		}
		if key, attr := sdp.CutAttribute(value); b2s(key) == "rtpmap" {
			_, _, _, _, err = sdp.ParseRTPMap(attr)
		}
	}
	if err != io.EOF {
		return nil, nil, err
	}
	return proto, payloadTypes, nil
}

// nextRTPMap returns the first rtpmap of a valid section and the bytes read to discard, 0 if none are left.
func nextRTPMap(section []byte) (payloadType uint8, encoding []byte, clockRate uint32, params []byte, n int) {
	for {
		typ, value, nline, err := sdp.NextLine(section[n:])
		if err != nil {
			return 0, nil, 0, nil, 0
		}
		n += nline
		if typ != 'a' {
			continue
		}
		if key, attr := sdp.CutAttribute(value); b2s(key) == "rtpmap" {
			payloadType, encoding, clockRate, params, _ = sdp.ParseRTPMap(attr)
			return payloadType, encoding, clockRate, params, n
		}
	}
}

func hasRTPMap(section []byte, payloadType uint8) bool {
	for {
		pt, _, _, _, n := nextRTPMap(section)
		if n == 0 || pt == payloadType {
			return n != 0
		}
		section = section[n:]
	}
}

// findFmtp returns the params of the payload type's fmtp attribute, nil if none.
func findFmtp(section []byte, payloadType uint8) []byte {
	for {
		typ, value, n, err := sdp.NextLine(section)
		if err != nil {
			return nil
		}
		section = section[n:]
		if typ != 'a' {
			continue
		}
		if key, attr := sdp.CutAttribute(value); b2s(key) == "fmtp" {
			pt, params, err := sdp.ParseFmtp(attr)
			if err == nil && pt == payloadType {
				return params
			}
		}
	}
}

func hasPayloadType(payloadTypes []byte, payloadType uint8) bool {
	for {
		pt, n, err := sdp.NextFormat(payloadTypes)
		if err != nil || pt == payloadType {
			return err == nil
		}
		payloadTypes = payloadTypes[n:]
	}
}

// b2s converts byte slice to a string without memory allocation.
func b2s(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }
