//go:build !tinygo && linux

package main

import (
	"encoding/base64"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/media/rtp"
	"github.com/soypat/lneto/media/sdp"
)

const (
	startCode = "\x00\x00\x00\x01" // Precedes each NAL unit in a H.264 byte stream, Annex B.

	// NAL unit types.
	nalIDR   = 5 // Key frame.
	nalSTAPA = 24
	nalFUA   = 28
)

var _ rtp.Depacketizer = (*h264)(nil)

// h264 rebuilds H.264 access units as a byte stream, which players understand. RFC 6184, non-interleaved mode.
type h264 struct {
	params     [512]byte // Parameter sets the session describes, as a byte stream. Key frames need them.
	numParams  int
	inFragment bool // A NAL unit's fragments are being received and none were lost.
}

// Open implements [rtp.Depacketizer].
func (h *h264) Open(p *rtp.Params) error {
	h.numParams = 0
	h.inFragment = false
	fmtp := p.Fmtp
	for {
		key, value, n, err := sdp.NextParam(fmtp)
		if err != nil {
			return nil
		}
		fmtp = fmtp[n:]
		switch string(key) {
		case "packetization-mode":
			if string(value) != "0" && string(value) != "1" {
				return lneto.ErrUnsupported // Interleaved mode needs reordering.
			}
		case "sprop-parameter-sets":
			if err = h.addParams(value); err != nil {
				return err
			}
		}
	}
}

// addParams keeps comma separated base64 NAL units.
func (h *h264) addParams(sets []byte) error {
	for len(sets) > 0 {
		set := sets
		sets = nil
		for i := range set {
			if set[i] == ',' {
				set, sets = set[:i], set[i+1:]
				break
			}
		}
		dst := h.params[h.numParams:]
		if len(startCode)+base64.StdEncoding.DecodedLen(len(set)) > len(dst) {
			return lneto.ErrBufferFull
		}
		n := copy(dst, startCode)
		m, err := base64.StdEncoding.Decode(dst[n:], set)
		if err != nil {
			return err
		}
		h.numParams += n + m
	}
	return nil
}

// Depacketize implements [rtp.Depacketizer].
func (h *h264) Depacketize(dst []byte, n int, pkt *rtp.Packet) (unitLen int, done bool, err error) {
	if pkt.Lost > 0 {
		h.inFragment = false
	}
	nal := pkt.Payload
	if len(nal) < 2 {
		return 0, pkt.Marker, lneto.ErrTruncatedFrame
	}
	switch typ := nal[0] & 0x1f; {
	case typ >= 1 && typ < nalSTAPA:
		n, err = h.appendNAL(dst, n, nal[0], nal[1:])
	case typ == nalSTAPA:
		for nal = nal[1:]; len(nal) > 0 && err == nil; {
			if len(nal) < 3 {
				return 0, pkt.Marker, lneto.ErrTruncatedFrame
			}
			size := int(nal[0])<<8 | int(nal[1])
			nal = nal[2:]
			if size == 0 || size > len(nal) {
				return 0, pkt.Marker, lneto.ErrInvalidLengthField
			}
			n, err = h.appendNAL(dst, n, nal[0], nal[1:size])
			nal = nal[size:]
		}
	case typ == nalFUA:
		const start, end = 1 << 7, 1 << 6
		fu := nal[1]
		if fu&start != 0 {
			h.inFragment = true
			n, err = h.appendNAL(dst, n, nal[0]&0xe0|fu&0x1f, nal[2:])
		} else if h.inFragment {
			n, err = appendBytes(dst, n, nal[2:])
		} // Else its start was lost.
		if fu&end != 0 {
			h.inFragment = false
		}
	default:
		err = lneto.ErrUnsupported
	}
	return n, pkt.Marker, err
}

// appendNAL appends a NAL unit to the access unit in dst[:n], after the parameter sets if it is a key frame without its own.
func (h *h264) appendNAL(dst []byte, n int, header byte, data []byte) (int, error) {
	var err error
	if n == 0 && header&0x1f == nalIDR {
		n, err = appendBytes(dst, n, h.params[:h.numParams])
	}
	if err == nil {
		n, err = appendBytes(dst, n, []byte(startCode))
	}
	if err == nil {
		n, err = appendBytes(dst, n, []byte{header})
	}
	if err == nil {
		n, err = appendBytes(dst, n, data)
	}
	return n, err
}

func appendBytes(dst []byte, n int, b []byte) (int, error) {
	if len(b) > len(dst)-n {
		return n, lneto.ErrBufferFull
	}
	return n + copy(dst[n:], b), nil
}
