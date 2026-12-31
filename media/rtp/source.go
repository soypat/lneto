package rtp

import (
	"math"

	"github.com/soypat/lneto/ntp"
)

const (
	// maxDropout is the most packets missing at once before sequence numbers are taken to have restarted. RFC 3550 A.1.
	maxDropout = 3000
	// maxMisorder is how late a packet may be before sequence numbers are taken to have restarted. RFC 3550 A.1.
	maxMisorder = 100
	// lostUnknown is the count of packets lost when the sender or its sequence numbers start over.
	lostUnknown = math.MaxUint16
)

// source tracks the reception of the stream's sender, RFC 3550 A.1, A.3 and A.8. The zero value awaits one.
type source struct {
	ssrc    uint32
	baseSeq uint16
	maxSeq  uint16
	cycles  uint16 // Of maxSeq.
	// received counts late and duplicate packets too, as reports do.
	received      uint32
	expectedPrior uint32 // As of the last report.
	receivedPrior uint32 // As of the last report.
	transit       uint32 // Arrival minus timestamp of the last packet, in its clock.
	jitter        uint32 // In 1/16 of a tick.
	// candidate sent a packet which can't belong to the stream. Another in sequence and it is the new sender.
	candidate     uint32
	candidateNext uint16
	hasCandidate  bool
	synced        bool // Sender known.
	timed         bool // transit is set.
	bye           bool // Sender left.

	reportWall    ntp.Timestamp // Of the last sender report.
	reportTime    uint32
	reportArrival int64
	reportSSRC    uint32
	hasReport     bool
}

// receive updates with a packet. ok is false if it is not the stream's next. lost is the number of packets missing before it.
func (s *source) receive(ssrc uint32, seq uint16) (lost uint16, ok bool) {
	if !s.synced {
		s.restart(ssrc, seq)
		return 0, true
	}
	if ssrc == s.ssrc {
		delta := seq - s.maxSeq
		switch {
		case delta == 0 || delta > math.MaxUint16-maxMisorder:
			s.received++
			return 0, false
		case delta < maxDropout:
			if seq < s.maxSeq {
				s.cycles++
			}
			s.maxSeq = seq
			s.received++
			s.hasCandidate = false
			s.bye = false
			return delta - 1, true
		}
	} else if s.bye {
		s.restart(ssrc, seq)
		return lostUnknown, true
	}
	if s.hasCandidate && ssrc == s.candidate && seq == s.candidateNext {
		s.restart(ssrc, seq)
		return lostUnknown, true
	}
	s.candidate, s.candidateNext, s.hasCandidate = ssrc, seq+1, true
	return 0, false
}

// restart sets the sender, of which seq is the first packet. The last sender report is kept: it may precede media.
func (s *source) restart(ssrc uint32, seq uint16) {
	*s = source{
		ssrc: ssrc, baseSeq: seq, maxSeq: seq, received: 1, synced: true,
		reportWall: s.reportWall, reportTime: s.reportTime, reportArrival: s.reportArrival, reportSSRC: s.reportSSRC, hasReport: s.hasReport,
	}
}

// time updates jitter with the arrival of a packet received. now is in nanoseconds.
func (s *source) time(now int64, timestamp, clockRate uint32) {
	const second = 1e9
	sec, frac := uint64(now)/second, uint64(now)%second
	arrival := uint32(sec*uint64(clockRate) + frac*uint64(clockRate)/second)
	transit := arrival - timestamp
	if s.timed {
		d := int32(transit - s.transit)
		if d < 0 {
			d = -d
		}
		s.jitter += uint32(d) - (s.jitter+8)>>4
	}
	s.transit = transit
	s.timed = true
}

// receiveReport updates with a sender report, which is ignored if not of the sender.
func (s *source) receiveReport(now int64, ssrc uint32, wall ntp.Timestamp, rtpTime uint32) {
	if !s.synced || ssrc == s.ssrc {
		s.reportWall, s.reportTime, s.reportArrival, s.reportSSRC, s.hasReport = wall, rtpTime, now, ssrc, true
	}
}

// report returns the wall clock and timestamp of the sender's last report.
func (s *source) report() (wall ntp.Timestamp, rtpTime uint32, ok bool) {
	if !s.hasReport || s.synced && s.ssrc != s.reportSSRC {
		return ntp.Timestamp{}, 0, false
	}
	return s.reportWall, s.reportTime, true
}

// reportBlock returns the report on the sender and starts the interval of the next one. Sender must be known.
func (s *source) reportBlock(now int64) ReportBlock {
	highest := uint32(s.cycles)<<16 | uint32(s.maxSeq)
	expected := highest - uint32(s.baseSeq) + 1
	rb := ReportBlock{
		SSRC:           s.ssrc,
		CumulativeLost: int32(expected - s.received),
		HighestSeq:     highest,
		Jitter:         s.jitter >> 4,
	}
	interval := expected - s.expectedPrior
	lost := int32(interval - (s.received - s.receivedPrior))
	if lost > 0 { // So is interval.
		rb.FractionLost = uint8(uint64(lost) << 8 / uint64(interval))
	}
	s.expectedPrior, s.receivedPrior = expected, s.received
	if wall, _, ok := s.report(); ok {
		rb.LastSR = uint32(wall.Uint64() >> 16)
		elapsed := uint64(now - s.reportArrival)
		const second = 1e9
		rb.DelaySinceSR = uint32(elapsed/second<<16 | elapsed%second<<16/second)
	}
	return rb
}
