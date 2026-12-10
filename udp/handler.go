package udp

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

var _ lneto.StackNode = (*Handler)(nil)

const (
	sizeIPv4Header = 20
	sizeIPv6Header = 40
)

var errStillOpen = errors.New("close udp conn before opening")

// Config configures a [Handler] or [Conn] with pre-allocated buffers and queue sizes.
type Config struct {
	// RxBuf is the buffer for incoming datagram payloads.
	RxBuf []byte
	// TxBuf is the buffer for outgoing datagram payloads.
	TxBuf []byte
	// RxQueueSize is the maximum number of incoming datagrams queued.
	RxQueueSize int
	// TxQueueSize is the maximum number of outgoing datagrams queued.
	TxQueueSize int
	// MTU bounds datagram payloads to MTU minus IP (20 or 40 by peer family) and UDP headers.
	// Must be greater than 48 to fit IPv6 and UDP headers and 1 byte of data.
	MTU uint16
	// RWBackoff is the backoff of [Conn] blocking calls. Required by [Conn], ignored by [Handler].
	RWBackoff lneto.BackoffStrategy
}

// addrPort is a pointer-free IP address and port. alen is 0 when address is unset.
type addrPort struct {
	addr [16]byte
	port uint16
	alen uint8
}

func addrPortFrom(ap netip.AddrPort) (a addrPort) {
	addr := ap.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		copy(a.addr[:], a4[:])
		a.alen = 4
	} else if addr.Is6() {
		a.addr = addr.As16()
		a.alen = 16
	}
	a.port = ap.Port()
	return a
}

func (a *addrPort) ip() []byte { return a.addr[:a.alen] }

func (a *addrPort) netip() netip.AddrPort {
	var addr netip.Addr
	switch a.alen {
	case 4:
		addr = netip.AddrFrom4([4]byte(a.addr[:4]))
	case 16:
		addr = netip.AddrFrom16(a.addr)
	}
	return netip.AddrPortFrom(addr, a.port)
}

// isGroup reports whether a is a multicast or IPv4 limited broadcast address, which replies do not come from.
func (a *addrPort) isGroup() bool {
	return internal.IsMulticastIPAddr(a.ip()) || a.alen == 4 && [4]byte(a.addr[:4]) == [4]byte{255, 255, 255, 255}
}

// dgram is the metadata of a datagram whose payload is held in a ring.
type dgram struct {
	length uint16
	lport  uint16
	peer   addrPort // rx: source. tx: destination.
}

// Handler implements UDP datagram queueing for one or more local ports without locking or deadlines.
// Connected handlers filter received datagrams by remote address. [Conn] wraps Handler to provide a goroutine-safe socket API.
type Handler struct {
	// connid is the [lneto.StackNode] connection ID and [ConnHandle] generation. Changes on Configure, Open and Abort.
	connid atomic.Uint32
	// lports are local port ranges data is received on and may be sent from. Empty when not open.
	lports []struct{ start, n uint16 }
	// remote is the connected peer. Unset (alen==0) on unconnected handlers.
	remote addrPort
	rxRing internal.Ring
	rx     []dgram
	txRing internal.Ring
	tx     []dgram
	mtu    uint16
	closed bool
}

// Configure sets buffers and queue sizes and aborts the handler.
func (h *Handler) Configure(cfg Config) error {
	if len(cfg.RxBuf) == 0 || len(cfg.TxBuf) == 0 || cfg.RxQueueSize <= 0 || cfg.TxQueueSize <= 0 ||
		int(cfg.MTU) <= sizeIPv6Header+sizeHeader {
		return lneto.ErrInvalidConfig
	}
	h.Abort()
	h.mtu = cfg.MTU
	h.rxRing = internal.Ring{Buf: cfg.RxBuf}
	h.txRing = internal.Ring{Buf: cfg.TxBuf}
	internal.SliceReuse(&h.rx, cfg.RxQueueSize)
	internal.SliceReuse(&h.tx, cfg.TxQueueSize)
	h.rx = h.rx[:0:cfg.RxQueueSize] // Capacity bounds queue.
	h.tx = h.tx[:0:cfg.TxQueueSize]
	return nil
}

// Open opens handler on lport. A valid remote connects it: only datagrams from remote are received and [Handler.Write] sends to it.
func (h *Handler) Open(lport uint16, remote netip.AddrPort) error {
	if h.IsOpen() {
		return errStillOpen
	} else if h.mtu == 0 {
		return lneto.ErrInvalidConfig
	} else if lport == 0 {
		return lneto.ErrZeroSource
	} else if remote.IsValid() && remote.Port() == 0 {
		return lneto.ErrZeroDestination
	}
	h.Abort()
	h.lports = append(h.lports, struct{ start, n uint16 }{start: lport, n: 1})
	h.remote = addrPortFrom(remote)
	return nil
}

// AddLocalPorts adds ports [start, start+n) to an open unconnected handler, after which [Handler.LocalPort] returns 0.
func (h *Handler) AddLocalPorts(start, n uint16) error {
	if !h.IsOpen() {
		return net.ErrClosed
	} else if h.remote.alen != 0 || start == 0 || n == 0 || int(start)+int(n) > 1<<16 {
		return lneto.ErrInvalidConfig
	}
	h.lports = append(h.lports, struct{ start, n uint16 }{start: start, n: n})
	return nil
}

// LocalPort returns the local port of a handler open on a single port, else 0.
func (h *Handler) LocalPort() uint16 {
	if len(h.lports) == 1 && h.lports[0].n == 1 {
		return h.lports[0].start
	}
	return 0
}

func (h *Handler) isLocalPort(port uint16) bool {
	for _, r := range h.lports {
		if port >= r.start && int(port) < int(r.start)+int(r.n) {
			return true
		}
	}
	return false
}

// RemoteAddrPort returns the connected remote, or zero value if unconnected.
func (h *Handler) RemoteAddrPort() netip.AddrPort {
	if h.remote.alen == 0 {
		return netip.AddrPort{}
	}
	return h.remote.netip()
}

// Protocol implements [lneto.StackNode].
func (h *Handler) Protocol() uint64 { return uint64(lneto.IPProtoUDP) }

// ConnectionID implements [lneto.StackNode].
func (h *Handler) ConnectionID() *atomic.Uint32 { return &h.connid }

// Demux implements [lneto.StackNode]. Queues the payload of a UDP frame at carrierData[frameOffset:].
// carrierData starts with the IP header if frameOffset is non-zero; its source is the datagram's sender.
// Returns [lneto.ErrMismatch] if datagram is not for a local port or not from the connected remote.
func (h *Handler) Demux(carrierData []byte, frameOffset int) error {
	if !h.IsOpen() {
		if h.closed && len(h.tx) > 0 {
			return lneto.ErrPacketDrop // Keep node registered to flush tx.
		}
		return net.ErrClosed
	}
	ufrm, err := NewFrame(carrierData[frameOffset:])
	if err != nil {
		return err
	}
	lport := ufrm.DestinationPort()
	if !h.isLocalPort(lport) {
		return lneto.ErrMismatch
	}
	peer := addrPort{port: ufrm.SourcePort()}
	if src := ipSource(carrierData, frameOffset); src != nil {
		peer.alen = uint8(copy(peer.addr[:], src))
	}
	if h.remote.alen != 0 && !h.isFromRemote(&peer) {
		return lneto.ErrMismatch
	}
	// No CRC validation at this level.
	ul := ufrm.Length()
	if ul < sizeHeader {
		return lneto.ErrInvalidLengthField
	} else if int(ul) > len(ufrm.RawData()) {
		return lneto.ErrTruncatedFrame
	}
	payload := ufrm.Payload()
	if len(h.rx) == cap(h.rx) || h.rxRing.Free() < len(payload) {
		return lneto.ErrExhausted
	}
	if len(payload) > 0 {
		h.rxRing.Write(payload)
	}
	*internal.SliceReclaim(&h.rx) = dgram{length: uint16(len(payload)), lport: lport, peer: peer}
	return nil
}

// isFromRemote reports whether peer is the connected remote. Source address is not checked if unknown or remote is a group address.
func (h *Handler) isFromRemote(peer *addrPort) bool {
	if peer.port != h.remote.port {
		return false
	} else if peer.alen == 0 || h.remote.isGroup() {
		return true
	}
	return peer.alen == h.remote.alen && peer.addr == h.remote.addr
}

// ipSource returns the source address of the IP header at carrierData[0:frameOffset], or nil if there is none.
func ipSource(carrierData []byte, frameOffset int) []byte {
	if frameOffset < sizeIPv4Header {
		return nil
	}
	switch carrierData[0] >> 4 {
	case 4:
		return carrierData[12:16]
	case 6:
		if frameOffset >= sizeIPv6Header {
			return carrierData[8:24]
		}
	}
	return nil
}

// Encapsulate implements [lneto.StackNode]. Writes next queued datagram as a UDP frame at carrierData[offsetToFrame:]
// and its destination address to the IP header at carrierData[offsetToIP:] if offsetToIP>=0.
// A datagram that does not fit the carrier is dropped with [lneto.ErrShortBuffer].
// Returns [net.ErrClosed] once a closed handler sent all queued datagrams.
func (h *Handler) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	if len(h.tx) == 0 {
		if !h.IsOpen() {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	buf := carrierData[offsetToFrame:]
	ufrm, err := NewFrame(buf)
	if err != nil {
		return 0, err
	}
	dg := internal.SliceDequeueFront(&h.tx)
	dlen := int(dg.length)
	if len(buf)-sizeHeader < dlen {
		h.txRing.ReadDiscard(dlen)
		return 0, lneto.ErrShortBuffer
	}
	if dlen > 0 {
		n, err := h.txRing.Read(buf[sizeHeader : sizeHeader+dlen])
		if err != nil || n != dlen {
			panic("udp encapsulate tx ring read")
		}
	}
	ufrm.SetSourcePort(dg.lport)
	ufrm.SetDestinationPort(dg.peer.port)
	ufrm.SetLength(uint16(sizeHeader + dlen))
	if offsetToIP >= 0 && dg.peer.alen != 0 {
		err = internal.SetIPAddrs(carrierData[offsetToIP:], 0, nil, dg.peer.ip())
		if err != nil {
			return 0, err // IP family mismatch: datagram dropped.
		}
	}
	return sizeHeader + dlen, nil
}

// Write queues datagram b to the connected remote. See [Handler.WriteTo] for errors.
func (h *Handler) Write(b []byte) (int, error) {
	if !h.IsOpen() {
		return 0, net.ErrClosed
	} else if h.remote.alen == 0 {
		return 0, lneto.ErrZeroDestination
	}
	return h.write(b, h.lports[0].start, &h.remote)
}

// WriteTo queues datagram b from lport to raddr. Errors:
//   - [lneto.ErrExhausted]: datagram queue or buffer full, retrying later may succeed.
//   - [lneto.ErrShortBuffer]: b exceeds MTU or buffer size; permanent.
//   - [lneto.ErrInvalidAddr]: lport not open; [lneto.ErrZeroDestination]: raddr invalid.
//   - [lneto.ErrMismatch]: raddr is not the remote of a connected handler.
func (h *Handler) WriteTo(b []byte, lport uint16, raddr netip.AddrPort) (int, error) {
	if !h.IsOpen() {
		return 0, net.ErrClosed
	} else if !raddr.IsValid() || raddr.Port() == 0 {
		return 0, lneto.ErrZeroDestination
	} else if !h.isLocalPort(lport) {
		return 0, lneto.ErrInvalidAddr
	}
	peer := addrPortFrom(raddr)
	if h.remote.alen != 0 && peer != h.remote {
		return 0, lneto.ErrMismatch
	}
	return h.write(b, lport, &peer)
}

func (h *Handler) write(b []byte, lport uint16, peer *addrPort) (int, error) {
	ipHdr := sizeIPv6Header
	if peer.alen == 4 {
		ipHdr = sizeIPv4Header
	}
	if len(b) > int(h.mtu)-ipHdr-sizeHeader || len(b) > h.txRing.Size() {
		return 0, lneto.ErrShortBuffer
	} else if len(h.tx) == cap(h.tx) || h.txRing.Free() < len(b) {
		return 0, lneto.ErrExhausted
	}
	if len(b) > 0 {
		h.txRing.Write(b)
	}
	*internal.SliceReclaim(&h.tx) = dgram{length: uint16(len(b)), lport: lport, peer: *peer}
	return len(b), nil
}

// ReadNext dequeues next datagram into b discarding what does not fit (SOCK_DGRAM), returning
// the local port it was received on and its sender. Returns [lneto.ErrExhausted] if none is queued
// and [net.ErrClosed] if none is queued and none can arrive. Use [Handler.BufferedInputNext] to detect truncation.
func (h *Handler) ReadNext(b []byte) (n int, lport uint16, raddr netip.AddrPort, err error) {
	if len(h.rx) == 0 {
		if !h.IsOpen() {
			return 0, 0, raddr, net.ErrClosed
		}
		return 0, 0, raddr, lneto.ErrExhausted
	}
	dg := internal.SliceDequeueFront(&h.rx)
	dlen := int(dg.length)
	n, _ = h.rxRing.Read(b[:min(len(b), dlen)])
	if n < dlen {
		h.rxRing.ReadDiscard(dlen - n)
	}
	return n, dg.lport, dg.peer.netip(), nil
}

// BufferedInputNext returns the size of the next datagram to read.
func (h *Handler) BufferedInputNext() int {
	if len(h.rx) == 0 {
		return 0
	}
	return int(h.rx[0].length)
}

// IsOpen reports whether handler is open and not closed.
func (h *Handler) IsOpen() bool { return len(h.lports) > 0 && !h.closed }

// IsRecyclable reports whether handler was aborted, or closed and done transmitting.
// Unread received datagrams do not prevent recycling.
func (h *Handler) IsRecyclable() bool {
	return len(h.lports) == 0 || h.closed && len(h.tx) == 0
}

// Close stops writes and reception. Queued datagrams are still sent and received ones may still be read.
func (h *Handler) Close() { h.closed = true }

// Abort discards all state and changes connection ID. Buffers are kept for reuse.
func (h *Handler) Abort() {
	h.connid.Add(1)
	h.lports = h.lports[:0]
	h.remote = addrPort{}
	h.rx = h.rx[:0]
	h.tx = h.tx[:0]
	h.rxRing.Reset()
	h.txRing.Reset()
	h.closed = false
}

// BufferedInput returns the number of unread payload bytes.
func (h *Handler) BufferedInput() int { return h.rxRing.Buffered() }

// BufferedOutput returns the number of queued unsent payload bytes.
func (h *Handler) BufferedOutput() int { return h.txRing.Buffered() }

// SizeInput returns the size of the receive buffer.
func (h *Handler) SizeInput() int { return h.rxRing.Size() }

// SizeOutput returns the size of the transmit buffer.
func (h *Handler) SizeOutput() int { return h.txRing.Size() }

// FreeOutput returns the number of free bytes in the transmit buffer.
func (h *Handler) FreeOutput() int { return h.txRing.Free() }

// FreeInput returns the number of free bytes in the receive buffer.
func (h *Handler) FreeInput() int { return h.rxRing.Free() }
