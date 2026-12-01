package udp

import (
	"net"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

// Handler implements the stateless UDP frame processing logic. It manages
// rx/tx ring buffers and datagram queues without locking or deadlines.
// [Conn] wraps Handler to provide a goroutine-safe socket API.
type Handler struct {
	connid   atomic.Uint32
	rxRing   internal.Ring
	rxDgrams []struct {
		length uint16
	}

	txRing   internal.Ring
	txDgrams []struct {
		length uint16
	}
	closeCalled bool
	lport       uint16
	rport       uint16
	mtu         uint16
	// maxPayload is the largest datagram payload that fits in mtu after IP and UDP headers.
	// Conservatively assumes IPv6 until [Conn.Open] sets the IP family.
	maxPayload uint16

	// RESETTABLE STATE MUST BE ZEROED IN [Handler.Abort]
}

const (
	sizeIPv4Header = 20
	sizeIPv6Header = 40
)

// Configure initializes the handler with the given buffer and queue configuration.
// Increments the connection ID, invalidating any prior stack registration.
func (h *Handler) Configure(cfg ConnConfig) error {
	if len(cfg.RxBuf) < sizeHeader || len(cfg.TxBuf) < sizeHeader ||
		cfg.RxQueueSize <= 0 || cfg.TxQueueSize <= 0 || int(cfg.MTU) <= sizeIPv6Header+sizeHeader {
		return lneto.ErrInvalidConfig
	}
	h.mtu = cfg.MTU
	h.setMaxPayload(sizeIPv6Header)
	h.connid.Add(1)
	h.rxRing = internal.Ring{Buf: cfg.RxBuf}
	h.txRing = internal.Ring{Buf: cfg.TxBuf}
	internal.SliceReuse(&h.rxDgrams, cfg.RxQueueSize)
	internal.SliceReuse(&h.txDgrams, cfg.TxQueueSize)
	h.closeCalled = false
	h.lport = 0
	h.rport = 0
	return nil
}

// SetPorts sets the local and remote ports for the connection.
// Both ports must be non-zero.
func (h *Handler) SetPorts(localPort, remotePort uint16) error {
	if localPort == 0 {
		return lneto.ErrZeroSource
	} else if remotePort == 0 {
		return lneto.ErrZeroDestination
	}
	h.lport = localPort
	h.rport = remotePort
	return nil
}

// LocalPort returns the local port set by [Handler.SetPorts].
func (h *Handler) LocalPort() uint16 {
	return h.lport
}

// Recv parses a UDP frame from buf, validates the ports and length fields,
// and enqueues the payload into the rx ring buffer. Returns [lneto.ErrMismatch]
// if source/destination ports don't match the configured ports.
func (h *Handler) Recv(buf []byte) error {
	if h.closeCalled {
		return net.ErrClosed
	}
	ufrm, err := NewFrame(buf)
	if err != nil {
		return err
	} else if ufrm.DestinationPort() != h.lport || ufrm.SourcePort() != h.rport {
		return lneto.ErrMismatch
	}
	// Header size validation.
	// No CRC validation at this level.
	ul := ufrm.Length()
	if ul < sizeHeader {
		return lneto.ErrInvalidLengthField
	} else if int(ul) > len(ufrm.RawData()) {
		return lneto.ErrTruncatedFrame
	}

	free := cap(h.rxDgrams) - len(h.rxDgrams)
	if free == 0 {
		return lneto.ErrExhausted
	}
	payload := ufrm.Payload()
	_, err = h.rxRing.Write(payload)
	if err != nil {
		return err
	}
	dgram := internal.SliceReclaim(&h.rxDgrams)
	dgram.length = uint16(len(payload))
	return nil
}

// Send dequeues the next pending datagram and writes a complete UDP frame
// (header + payload) into buf. Returns 0, nil if no datagrams are queued.
func (h *Handler) Send(buf []byte) (int, error) {
	if h.closeCalled {
		return 0, net.ErrClosed
	} else if len(h.txDgrams) == 0 {
		return 0, nil
	}
	ufrm, err := NewFrame(buf)
	if err != nil {
		return 0, err
	}
	avail := len(buf) - 8
	if avail < int(h.txDgrams[0].length) {
		return 0, lneto.ErrShortBuffer
	}
	dgram := internal.SliceDequeueFront(&h.txDgrams)
	n, err := h.txRing.Read(buf[8 : 8+dgram.length])
	if err != nil || n != int(dgram.length) {
		panic("udp send handler failure")
	}
	ufrm.SetSourcePort(h.lport)
	ufrm.SetDestinationPort(h.rport)
	ufrm.SetLength(8 + dgram.length)
	return int(8 + dgram.length), nil
}

// Write enqueues a datagram payload for later transmission via [Handler.Send].
// Returns [lneto.ErrExhausted] if the tx datagram queue or buffer is full, retrying later may succeed.
// Returns [lneto.ErrShortBuffer] if the datagram would exceed the configured MTU or the tx buffer size, which is permanent.
func (h *Handler) Write(b []byte) (int, error) {
	if len(b) > int(h.maxPayload) || len(b) > h.txRing.Size() {
		return 0, lneto.ErrShortBuffer
	}
	free := cap(h.txDgrams) - len(h.txDgrams)
	if free == 0 || h.txRing.Free() < len(b) {
		return 0, lneto.ErrExhausted
	}
	_, err := h.txRing.Write(b)
	if err != nil {
		return 0, err
	}
	dgram := internal.SliceReclaim(&h.txDgrams)
	dgram.length = uint16(len(b))
	return len(b), nil
}

// setMaxPayload sets the payload limit for datagrams carried by an IP header of ipHdrLen bytes.
// Configure guarantees mtu fits an IPv6 and UDP header so the subtraction does not underflow.
func (h *Handler) setMaxPayload(ipHdrLen int) {
	h.maxPayload = uint16(int(h.mtu) - ipHdrLen - sizeHeader)
}

// ReadNext dequeues the next received datagram into b. If b is smaller than the
// datagram, the remaining bytes are discarded (SOCK_DGRAM semantics).
// Returns 0, nil if no datagrams are available.
func (h *Handler) ReadNext(b []byte) (int, error) {
	if len(h.rxDgrams) == 0 {
		return 0, nil
	}
	// SOCK_DGRAM semantics. Read up to len(b) bytes and discard unread portion of datagram.
	dgram := internal.SliceDequeueFront(&h.rxDgrams)
	n, err := h.rxRing.Read(b[:min(len(b), int(dgram.length))])
	if err != nil {
		panic("udp readnext rx ring failure")
	}
	discard := int(dgram.length) - len(b)
	if discard > 0 {
		discarded, _ := h.rxRing.ReadDiscard(discard)
		if discarded != discard {
			panic("udp readnext discard failure")
		}
	}
	return n, nil
}

// IsOpen returns true if the handler can send/receive data.
func (h *Handler) IsOpen() bool {
	return !h.closeCalled && h.lport > 0
}

// Close closes the connection. Calls to [Handler.Send] and [Handler.Recv] will
// return [net.ErrClosed] after Close is called.
func (h *Handler) Close() {
	h.closeCalled = true
}

// Abort resets the handler, discarding all buffered data and incrementing the
// connection ID. Buffers are retained for reuse.
func (h *Handler) Abort() {
	h.connid.Add(1)
	h.rxDgrams = h.rxDgrams[:0]
	h.txDgrams = h.txDgrams[:0]
	h.closeCalled = false
	h.lport = 0
	h.rport = 0
	h.setMaxPayload(sizeIPv6Header)
	h.txRing.Reset()
	h.rxRing.Reset()
}

// BufferedInputNext returns the size of the next datagram to read. A call
// to [Handler.ReadNext] will read up to this amount of bytes.
func (h *Handler) BufferedInputNext() int {
	if len(h.rxDgrams) == 0 {
		return 0
	}
	return int(h.rxDgrams[0].length)
}

// BufferedInput returns the number of unread bytes in the receive buffer.
func (h *Handler) BufferedInput() int {
	return h.rxRing.Buffered()
}

// BufferedUnsent returns the number of written but unsent bytes in the transmit buffer.
func (h *Handler) BufferedOutput() int {
	return h.txRing.Buffered()
}

// SizeInput returns the total size of the receive ring buffer.
func (h *Handler) SizeInput() int {
	return h.rxRing.Size()
}

// SizeOutput returns the total size of the transmit ring buffer.
func (h *Handler) SizeOutput() int {
	return h.txRing.Size()
}

// FreeOutput returns the number of free bytes in the transmit buffer.
// This tells the user how many bytes can be written with Write method before write failing.
func (h *Handler) FreeOutput() int {
	return h.txRing.Free()
}

// FreeInput returns the number of free bytes in the receive buffer.
func (h *Handler) FreeInput() int {
	return h.rxRing.Free()
}
