package udp

import (
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

const (
	sizeIPv4Header = 20
	sizeIPv6Header = 40
)

// ConnConfig configures a [Mux] which is the basic building block for all UDP connections.
type ConnConfig struct {
	// RxBuf is the buffer for incoming datagrams.
	RxBuf []byte
	// TxBuf is the buffer for outgoing datagrams.
	TxBuf []byte
	// RxQueueSize is the maximum number of incoming datagrams that can be queued.
	RxQueueSize int
	// TxQueueSize is the maximum number of outgoing datagrams that can be queued.
	TxQueueSize int
	// RWBackoff sets the backoff policy for backoff when data unavailable on Read or buffer full on Write.
	// This field is ineffective on configuring a [Mux].
	// If not set a default backoff strategy will be used. See [internal.BackoffConnRW].
	RWBackoff lneto.BackoffStrategy
	// MTU is mechanism to reject Write payloads that would not fit in an IP frame.
	// Must be greater than 48 to fit IPv6 and UDP headers and 1 byte of data.
	// [Conn.Write] assumes IPv6 framing until [Conn.Open] is called.
	MTU uint16
	// AllowEmptyDatagramsRx allows for receive of empty datagrams.
	AllowEmptyDatagramsRx bool
}

type dgram struct {
	length uint16
	lport  uint16
	peer   addrPort // rx: source, tx: destination
}

type addrPort struct {
	addr    [16]byte
	port    uint16
	addrlen uint8
}

func (a *addrPort) netip() netip.AddrPort {
	s, _ := netip.AddrFromSlice(a.ip())
	return netip.AddrPortFrom(s, a.port)
}
func (a *addrPort) ip() []byte { return a.addr[:a.addrlen] }
func equalAddrPort(a, b *addrPort) bool {
	return a.port == b.port && internal.BytesEqual(a.ip(), b.ip())
}
func addrPortFrom(ap netip.AddrPort) (a addrPort) {
	addr := ap.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		copy(a.addr[:], a4[:])
		a.addrlen = 4
	} else if addr.Is6() {
		a.addr = addr.As16()
		a.addrlen = 16
	}
	a.port = ap.Port()
	return a
}

// Mux is the non-blocking building block for all UDP connection schemes.
// Mux is wrapped by [Conn] and [PacketConn] for concurrent safe use.
type Mux struct {
	connid   atomic.Uint32
	rxRing   internal.Ring
	vld      lneto.Validator
	rxDgrams []dgram

	txRing   internal.Ring
	txDgrams []dgram
	// lports are the ranges of local ports. On open a single port is set. More ports added with [Mux.AddLocalPortRange]
	lports []struct{ start, n uint16 }
	mtu    uint16
	// maxPayload is the largest datagram payload that fits in mtu after IP and UDP headers.
	// Conservatively assumes IPv6 until [Conn.Open] sets the IP family.
	maxPayload  uint16
	remote      addrPort
	closeCalled bool
	noRxEmpty   bool
	// RESETTABLE STATE MUST BE ZEROED IN [Mux.Abort]
}

func (mux *Mux) reset() {
	// can't use struct assign due to Go memory model regarding atomics.
	mux.connid.Add(1)
	mux.rxRing.Reset()
	mux.rxDgrams = mux.rxDgrams[:0]
	mux.txRing.Reset()
	mux.txDgrams = mux.txDgrams[:0]
	mux.lports = mux.lports[:0]
	mux.maxPayload = 0
	mux.remote = addrPort{}
	mux.closeCalled = false
}

// Configure initializes the handler with the given buffer and queue configuration.
// Increments the connection ID, invalidating any prior stack registration.
// Needs Open call after configuration to work.
func (mux *Mux) Configure(cfg ConnConfig) error {
	if len(cfg.RxBuf) == 0 || len(cfg.TxBuf) == 0 || cfg.RxQueueSize <= 0 || cfg.TxQueueSize <= 0 ||
		int(cfg.MTU) <= sizeIPv6Header+sizeHeader {
		return lneto.ErrInvalidConfig
	}
	mux.reset()
	mux.noRxEmpty = !cfg.AllowEmptyDatagramsRx
	mux.mtu = cfg.MTU
	mux.rxRing = internal.Ring{Buf: cfg.RxBuf}
	mux.txRing = internal.Ring{Buf: cfg.TxBuf}
	internal.SliceReuse(&mux.rxDgrams, cfg.RxQueueSize)
	internal.SliceReuse(&mux.txDgrams, cfg.TxQueueSize)
	mux.rxDgrams = mux.rxDgrams[:0:cfg.RxQueueSize] // Capacity bounds queue.
	mux.txDgrams = mux.txDgrams[:0:cfg.TxQueueSize]
	return nil
}

// Close stops writes and reception. Queued datagrams are still sent and received ones may still be read.
func (mux *Mux) Close() { mux.closeCalled = true }

// Abort immediately discards all connection state and forcefully terminates connection.
func (mux *Mux) Abort() { mux.reset() }

// Open opens handler on a single port range. raddr is optionally valid and if valid will filter incoming datagrams with it.
func (mux *Mux) Open(startLocalPort, numPortsInRange uint16, raddr netip.AddrPort) error {
	if !mux.IsRxClosed() || !mux.IsTxClosed() {
		return errStillOpen
	} else if mux.mtu == 0 {
		return lneto.ErrInvalidConfig
	} else if startLocalPort == 0 {
		return lneto.ErrZeroSource
	} else if raddr.IsValid() && raddr.Port() == 0 {
		return lneto.ErrZeroDestination
	}
	mux.reset()
	mux.remote = addrPortFrom(raddr)
	if raddr.Addr().Is4() {
		mux.setMaxPayload(sizeIPv4Header)
	} else {
		mux.setMaxPayload(sizeIPv6Header) // Worst case if not IPv4.
	}
	mux.openRange(startLocalPort, numPortsInRange)
	return nil
}

// AddLocalPorts adds ports [start, start+n) to an open unconnected handler, after which [Mux.LocalPort] returns 0.
// [Mux.Open] must be called beforehand and handler Rx must be open.
func (mux *Mux) AddLocalPortRange(start, nports uint16) error {
	if mux.IsRxClosed() {
		return net.ErrClosed
	} else if mux.remote.addrlen != 0 || start == 0 || nports == 0 || int(start)+int(nports) > 1<<16 {
		return lneto.ErrInvalidConfig
	}
	mux.openRange(start, nports)
	return nil
}

func (mux *Mux) openRange(start, nports uint16) {
	port := internal.SliceReclaim(&mux.lports)
	port.start, port.n = start, nports
}

// idxOfRange returns index of port range corresponding to port. If no range found returns -1.
func (mux *Mux) idxOfRange(portQueried uint16) int {
	for i, r := range mux.lports {
		if portQueried >= r.start && int(portQueried) < int(r.start)+int(r.n) {
			return i
		}
	}
	return -1
}

// Protocol implements [lneto.StackNode].
func (mux *Mux) Protocol() uint64 { return uint64(lneto.IPProtoUDP) }

// ConnectionID implements [lneto.StackNode].
func (mux *Mux) ConnectionID() *atomic.Uint32 { return &mux.connid }

// LocalPort returns port provided in [Mux.Open]. Returns 0 if port ranges are being used.
func (mux *Mux) LocalPort() uint16 {
	if len(mux.lports) == 1 && mux.lports[0].n == 1 {
		return mux.lports[0].start
	}
	return 0
}

// RemoteAddrPort returns remote address handler Opened with.
func (mux *Mux) RemoteAddrPort() netip.AddrPort { return mux.remote.netip() }

// IsClosed reports if handler cannot receive more data. User can still read data received previous to closing from buffer.
func (mux *Mux) IsRxClosed() bool { return len(mux.lports) == 0 || mux.closeCalled }

// IsTxClosed reports if handler cannot send more data.
func (mux *Mux) IsTxClosed() bool {
	return len(mux.lports) == 0 || (mux.closeCalled && len(mux.txDgrams) == 0)
}

// IsClosed reports if Mux cannot send, receive nor has buffered data.
func (mux *Mux) IsClosed() bool {
	return mux.IsTxClosed() && len(mux.rxDgrams) == 0 // A closed Tx implies closed Rx. Count dgrams: empty ones are readable.
}

// Demux implements [lneto.StackNode]. Writes UDP frame starting at carrierData[frameOffset].
// carrierData starts with IP header if frameOffset is non-zero.
func (mux *Mux) Demux(carrierData []byte, frameOffset int) error {
	if mux.IsRxClosed() {
		if mux.IsTxClosed() {
			return net.ErrClosed // Both rx and tx closed.
		}
		return lneto.ErrPacketDrop // Can still flush tx, not aborted.
	}
	ufrm, err := NewFrame(carrierData[frameOffset:])
	if err != nil {
		return err
	}
	ufrm.ValidateSize(&mux.vld)
	if mux.vld.HasError() {
		return mux.vld.ErrPop()
	}
	lport := ufrm.DestinationPort()
	if mux.idxOfRange(lport) < 0 {
		return lneto.ErrMismatch
	}
	peer := addrPort{port: ufrm.SourcePort()}
	if frameOffset != 0 {
		if frameOffset < sizeIPv4Header || (carrierData[0]>>4 == 6 && frameOffset < sizeIPv6Header) {
			return lneto.ErrTruncatedFrame // Too short for IP header source address.
		}
		src, _, _, _, err := internal.GetIPAddr(carrierData)
		if err != nil {
			return err
		}
		peer.addrlen = uint8(copy(peer.addr[:], src))
	}
	if mux.remote.port != 0 && peer.port != mux.remote.port {
		return lneto.ErrMismatch
	} else if peer.addrlen != 0 && mux.remote.addrlen != 0 && !internal.IsMulticastIPAddr(mux.remote.ip()) &&
		!internal.BytesEqual(peer.ip(), mux.remote.ip()) {
		// Source IP unknown without IP header; multicast remotes are answered from unicast sources.
		return lneto.ErrMismatch
	}
	payload := ufrm.Payload()
	if mux.noRxEmpty && len(payload) == 0 {
		return lneto.ErrPacketDrop
	} else if mux.FreeInputQueue() == 0 || mux.rxRing.Free() < len(payload) {
		return lneto.ErrExhausted
	}
	if len(payload) > 0 {
		mux.rxRing.Write(payload)
	}
	*internal.SliceReclaim(&mux.rxDgrams) = dgram{length: uint16(len(payload)), lport: lport, peer: peer}
	return nil
}

// Encapsulate implements [lneto.StackNode]. Writes next queued datagram as UDP frame at carrierData[offsetToFrame:].
// Datagrams that do not fit buffer are dropped entirely.
func (mux *Mux) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (int, error) {
	if mux.IsTxClosed() {
		return 0, net.ErrClosed // If Tx closed then Rx guaranteed closed.
	} else if len(mux.txDgrams) == 0 {
		return 0, nil
	}
	buf := carrierData[offsetToFrame:]
	ufrm, err := NewFrame(buf)
	if err != nil {
		return 0, err
	}
	dg := internal.SliceDequeueFront(&mux.txDgrams)
	dlen := int(dg.length)
	if len(buf)-sizeHeader < dlen {
		mux.txRing.ReadDiscard(dlen)
		return 0, lneto.ErrShortBuffer
	}
	if dlen > 0 {
		n, err := mux.txRing.Read(buf[sizeHeader : sizeHeader+dlen])
		if n != dlen || err != nil {
			panic("udp encapsulate tx ring read")
		}
	}
	ufrm.SetSourcePort(dg.lport)
	ufrm.SetDestinationPort(dg.peer.port)
	ufrm.SetLength(uint16(sizeHeader + dlen))
	if offsetToIP >= 0 && dg.peer.addrlen != 0 {
		err = internal.SetIPAddrs(carrierData[offsetToIP:], 0, nil, dg.peer.ip()) // IP layer owns ID.
		if err != nil {
			return 0, err
		}
	}
	return sizeHeader + dlen, nil
}

// ReadNext dequeues next datagram into b discarding what does not fit (SOCK_DGRAM semantics).
//   - [lneto.ErrExhausted] if no datagram ready to read immediately.
//   - [net.ErrClosed] if no datagram ready to read and none can arrive.
func (mux *Mux) ReadNext(b []byte) (n int, lport uint16, raddr netip.AddrPort, err error) {
	if mux.BufferedInputQueue() == 0 {
		if mux.IsRxClosed() {
			return 0, 0, raddr, net.ErrClosed
		}
		return 0, 0, raddr, lneto.ErrExhausted
	}
	dg := internal.SliceDequeueFront(&mux.rxDgrams)
	dlen := int(dg.length)
	n, err = mux.rxRing.Read(b[:min(len(b), dlen)])
	if err != nil {
		panic("udp readnext ring read")
	} else if n < dlen {
		mux.rxRing.ReadDiscard(dlen - n)
	}
	return n, dg.lport, dg.peer.netip(), nil
}

// Write enqueues a datagram payload for later transmission on first port range port.
// See [Mux.WriteTo] for all errors.
func (mux *Mux) Write(b []byte) error {
	if mux.IsRxClosed() {
		return net.ErrClosed // Tx closes only once all is sent.
	} else if mux.remote.addrlen == 0 {
		return lneto.ErrZeroDestination
	}
	return mux.write(b, mux.lports[0].start, &mux.remote)
}

// WriteTo queues datagram from lport to raddr. Errors:
//   - [lneto.ErrExhausted]: datagram queue or buffer full, retrying later may succeed.
//   - [lneto.ErrShortBuffer]: b exceeds MTU or buffer size; permanent.
//   - [lneto.ErrInvalidAddr]: lport not open; [lneto.ErrZeroDestination]: raddr invalid.
//   - [lneto.ErrMismatch]: raddr is not the remote of a connected handler.
func (mux *Mux) WriteTo(b []byte, lport uint16, raddr netip.AddrPort) error {
	if mux.IsRxClosed() {
		return net.ErrClosed // Tx closes only once all is sent.
	} else if !raddr.IsValid() || raddr.Port() == 0 || raddr.Addr().IsUnspecified() {
		return lneto.ErrZeroDestination
	} else if mux.idxOfRange(lport) < 0 {
		return lneto.ErrInvalidAddr
	}
	peer := addrPortFrom(raddr)
	if mux.remote.addrlen != 0 && !equalAddrPort(&peer, &mux.remote) {
		return lneto.ErrMismatch
	}
	return mux.write(b, lport, &peer)
}

func (mux *Mux) write(b []byte, lport uint16, peer *addrPort) error {
	if len(b) > int(mux.maxPayload) || len(b) > mux.txRing.Size() {
		return lneto.ErrShortBuffer // Never fits: retrying would spin forever.
	} else if mux.FreeOutputQueue() == 0 || mux.FreeOutput() < len(b) {
		return lneto.ErrExhausted
	}
	mux.txRing.Write(b)
	*internal.SliceReclaim(&mux.txDgrams) = dgram{length: uint16(len(b)), lport: lport, peer: *peer}
	return nil
}

// setMaxPayload sets the payload limit for datagrams carried by an IP header of ipHdrLen bytes.
// Configure guarantees mtu fits an IPv6 and UDP header so the subtraction does not underflow.
func (mux *Mux) setMaxPayload(ipHdrLen int) {
	mux.maxPayload = uint16(int(mux.mtu) - ipHdrLen - sizeHeader)
}

// BufferedInput returns the number of unread bytes in the receive buffer.
func (mux *Mux) BufferedInput() int { return mux.rxRing.Buffered() }

// BufferedOutput returns the number of written but unsent bytes in the transmit buffer.
func (mux *Mux) BufferedOutput() int { return mux.txRing.Buffered() }

// SizeInput returns the total size of the receive ring buffer.
func (mux *Mux) SizeInput() int { return mux.rxRing.Size() }

// SizeOutput returns the total size of the transmit ring buffer.
func (mux *Mux) SizeOutput() int { return mux.txRing.Size() }

// FreeOutput returns the number of free bytes in the transmit buffer.
// This tells the user how many bytes can be written with Write method before write failing.
func (mux *Mux) FreeOutput() int { return mux.txRing.Free() }

// FreeInput returns the number of free bytes in the receive buffer.
func (mux *Mux) FreeInput() int { return mux.rxRing.Free() }

// FreeInputQueue returns number of datagrams handler can receive without processing before returning [lneto.ErrExhausted].
func (mux *Mux) FreeInputQueue() int { return cap(mux.rxDgrams) - len(mux.rxDgrams) }

// FreeOutputQueue returns number of datagrams handler can prepare to write without sending before returning [lneto.ErrExhausted].
func (mux *Mux) FreeOutputQueue() int { return cap(mux.txDgrams) - len(mux.txDgrams) }

// FreeInputQueue returns number of datagrams handler has buffered has received and are ready to read.
func (mux *Mux) BufferedInputQueue() int { return len(mux.rxDgrams) }

// BufferedOutputQueue returns number of datagrams handler has ready to send over network.
func (mux *Mux) BufferedOutputQueue() int { return len(mux.txDgrams) }

// BufferedInputNext returns the size of the next datagram to read.
func (mux *Mux) BufferedInputNext() int {
	if len(mux.rxDgrams) == 0 {
		return 0
	}
	return int(mux.rxDgrams[0].length)
}
