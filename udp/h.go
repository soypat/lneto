package udp

import (
	"sync/atomic"

	"github.com/soypat/lneto/internal"
)

type handler struct {
	connid   atomic.Uint32
	rxRing   internal.Ring
	rxDgrams []dgram

	txRing   internal.Ring
	txDgrams []dgram // probably can omit peer field here which is heavy on mem.

	lport uint16
	rport uint16
	mtu   uint16
	// maxPayload is the largest datagram payload that fits in mtu after IP and UDP headers.
	// Conservatively assumes IPv6 until [Conn.Open] sets the IP family.
	maxPayload  uint16
	remote      addrPort
	closeCalled bool
	// RESETTABLE STATE MUST BE ZEROED IN [Handler.Abort]
}

type dgram struct {
	length uint16
	peer   addrPort // rx: source, tx: destination
}

type addrPort struct {
	addr    [16]byte
	port    uint16
	addrlen uint8
}

func (h *handler) reset() {
	// can't use struct assign due to Go memory model regarding atomics.
	h.connid.Add(1)
	h.rxRing.Reset()
	h.rxDgrams = h.rxDgrams[:0]
	h.txRing.Reset()
	h.txDgrams = h.txDgrams[:0]
	h.lport = 0
	h.mtu = 0
	h.maxPayload = 0
	h.remote = addrPort{}
	h.closeCalled = true
}

func (h *handler) Abort() {
	h.reset()
}
