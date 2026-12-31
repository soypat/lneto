package rtp

import "github.com/soypat/lneto"

// Depacketizer rebuilds the media of one payload format from RTP payloads, i.e. H.264 as per RFC 6184. lneto ships none.
// It is an instance: owned by a single [Receiver] or [Conn]. It holds no media: units are built in the Receiver's memory.
type Depacketizer interface {
	// Open starts the stream p describes, dropping state of a previous one. An error refuses the stream.
	// Do not retain p nor its slices.
	Open(p *Params) error
	// Depacketize adds pkt to the unit held in dst[:n] and returns the unit's new length. done ends the unit,
	// as does the next packet with another timestamp. Returns [lneto.ErrBufferFull] if dst can not hold the unit,
	// which is then dropped. Any other error leaves the unit as it was but damaged. Do not retain dst nor pkt.
	Depacketize(dst []byte, n int, pkt *Packet) (unitLen int, done bool, err error)
}

// Params describe a stream as its SDP media section does. Slices are remote: unvalidated and valid during the call.
type Params struct {
	PayloadType uint8
	ClockRate   uint32
	// EncodingParams are those of rtpmap, i.e. the number of audio channels.
	EncodingParams []byte
	// Fmtp is iterated with [sdp.NextParam], i.e. to find H.264's sprop-parameter-sets.
	Fmtp []byte
}

// Packet is a received RTP packet. A [Depacketizer] gets them in sequence order.
type Packet struct {
	// Payload is a view of what carries the packet, i.e. an Ethernet frame. Valid during the call.
	Payload   []byte
	Timestamp uint32
	// Lost is the number of packets missing right before this one.
	Lost   uint16
	Marker bool
}

// Format is a payload format and the instance that rebuilds its media.
type Format struct {
	// Encoding is the format's name in an SDP rtpmap attribute, i.e. "H264". Letter case is ignored.
	Encoding     string
	Depacketizer Depacketizer
}

// Unit is what a [Depacketizer] built of the packets sharing a timestamp, i.e. a video frame.
type Unit struct {
	// Data is a view of one of [Config.Units].
	Data []byte
	// Timestamp in ticks of the stream's clock. See [Receiver.ClockRate].
	Timestamp uint32
	// Damaged units miss packets. Whether they are of use depends on the payload format.
	Damaged bool
}

// Stats of a stream since [Receiver.Open].
type Stats struct {
	PacketsReceived uint32 // Handed to the Depacketizer, or part of a dropped unit.
	PacketsLost     uint32 // Missing from the sequence.
	PacketsDropped  uint32 // Late, duplicate, or of another sender or payload type.
	UnitsReceived   uint32 // Completed, damaged included.
	UnitsDamaged    uint32
	UnitsDropped    uint32 // Too large, or with no free buffer to build them in.
}

// Config configures a [Receiver] or [Conn]. It holds all the memory a stream uses.
type Config struct {
	// Formats accepted in preference order. Required [1..255].
	Formats []Format
	// Units are the buffers units are built in, one each. Required [2..255] non-empty: one fills while another is read.
	// Each must fit the largest unit, i.e. a video key frame. More of them absorb a reader falling behind.
	Units [][]byte
	// SSRC identifies the receiver in its reports. Should be random.
	SSRC uint32
	// CNAME names the receiver in its reports. Required [1..255] bytes.
	CNAME string
	// Nanotime returns monotonic nanoseconds. Optional: without it reports carry no jitter nor delay.
	Nanotime func() int64
	// RWBackoff is the backoff of [Conn.NextUnit] while no unit is ready. Required by Conn, ineffective on Receiver.
	RWBackoff lneto.BackoffStrategy
}

// validate returns an error if cfg cannot configure a [Receiver].
func (cfg *Config) validate() error {
	if len(cfg.Formats) == 0 || len(cfg.Formats) > 255 ||
		len(cfg.Units) < 2 || len(cfg.Units) > 255 ||
		len(cfg.CNAME) == 0 || len(cfg.CNAME) > 255 {
		return lneto.ErrInvalidConfig
	}
	for i := range cfg.Formats {
		if cfg.Formats[i].Encoding == "" || cfg.Formats[i].Depacketizer == nil {
			return lneto.ErrInvalidConfig
		}
	}
	for i := range cfg.Units {
		if len(cfg.Units[i]) == 0 {
			return lneto.ErrInvalidConfig
		}
	}
	return nil
}
