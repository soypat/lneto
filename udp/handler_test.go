package udp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
)

var (
	testRemote4 = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080)
	testLocal4  = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), 1234)
	testRemote6 = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 8080)
	testLocal6  = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::2"), 1234)
)

// makeIPUDP returns an IPv4 or IPv6 carrier holding a UDP frame and the offset to the UDP frame.
func makeIPUDP(src, dst netip.AddrPort, payload []byte) ([]byte, int) {
	udpFrame := makeUDPFrame(src.Port(), dst.Port(), payload)
	var buf []byte
	var off int
	if src.Addr().Is4() {
		off = sizeIPv4Header
		buf = make([]byte, off+len(udpFrame))
		buf[0] = 0x45
		buf[9] = uint8(lneto.IPProtoUDP)
		s, d := src.Addr().As4(), dst.Addr().As4()
		copy(buf[12:16], s[:])
		copy(buf[16:20], d[:])
	} else {
		off = sizeIPv6Header
		buf = make([]byte, off+len(udpFrame))
		buf[0] = 0x60
		buf[6] = uint8(lneto.IPProtoUDP)
		s, d := src.Addr().As16(), dst.Addr().As16()
		copy(buf[8:24], s[:])
		copy(buf[24:40], d[:])
	}
	copy(buf[off:], udpFrame)
	return buf, off
}

// makeIPCarrier returns an empty IP header of the version of addr followed by room for a UDP frame of size frameSize.
func makeIPCarrier(addr netip.Addr, frameSize int) ([]byte, int) {
	if addr.Is4() {
		buf := make([]byte, sizeIPv4Header+frameSize)
		buf[0] = 0x45
		return buf, sizeIPv4Header
	}
	buf := make([]byte, sizeIPv6Header+frameSize)
	buf[0] = 0x60
	return buf, sizeIPv6Header
}

func newTestHandler(t *testing.T, bufSize int, queueSize int) *Handler {
	t.Helper()
	var h Handler
	err := h.Configure(Config{
		RxBuf:       make([]byte, bufSize),
		TxBuf:       make([]byte, bufSize),
		RxQueueSize: queueSize,
		TxQueueSize: queueSize,
		MTU:         ethernet.MaxMTU,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &h
}

func TestHandler_Configure(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{name: "ok", cfg: Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: 49}},
		{name: "no-rxbuf", cfg: Config{TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: 49}, wantErr: true},
		{name: "no-txbuf", cfg: Config{RxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: 49}, wantErr: true},
		{name: "zero-rxqueue", cfg: Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), TxQueueSize: 1, MTU: 49}, wantErr: true},
		{name: "zero-txqueue", cfg: Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, MTU: 49}, wantErr: true},
		{name: "mtu-fits-headers-only", cfg: Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: 48}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var h Handler
			err := h.Configure(tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Configure err=%v, wantErr=%v", err, tc.wantErr)
			}
			if err == nil && !h.IsRecyclable() {
				t.Fatal("configured handler not recyclable")
			}
		})
	}
}

// TestHandler_QueueSizeBound checks reconfiguring with a smaller queue size bounds the queue by the new size.
func TestHandler_QueueSizeBound(t *testing.T) {
	h := newTestHandler(t, 256, 4)
	err := h.Configure(Config{RxBuf: make([]byte, 256), TxBuf: make([]byte, 256), RxQueueSize: 1, TxQueueSize: 1, MTU: ethernet.MaxMTU})
	if err != nil {
		t.Fatal(err)
	} else if err = h.Open(testLocal4.Port(), testRemote4); err != nil {
		t.Fatal(err)
	}
	if _, err = h.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err = h.Write([]byte("b")); err != lneto.ErrExhausted {
		t.Fatalf("second Write err=%v, want %v", err, lneto.ErrExhausted)
	}
}

func TestHandler_DemuxFilter(t *testing.T) {
	var (
		mcast    = netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 251}), 5353)
		bcast    = netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 67)
		spoof4   = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 99}), testRemote4.Port())
		spoof6   = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::99"), testRemote6.Port())
		otherSrc = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 7}), 7777)
	)
	tests := []struct {
		name     string
		remote   netip.AddrPort // zero: unconnected.
		addPorts [2]uint16      // start, n. n==0: none added.
		src      netip.AddrPort
		dstPort  uint16
		noIP     bool // Demux bare UDP frame.
		wantErr  error
	}{
		{name: "unconnected-any-src", src: otherSrc, dstPort: 1234},
		{name: "unconnected-wrong-lport", src: otherSrc, dstPort: 999, wantErr: lneto.ErrMismatch},
		{name: "connected-match", remote: testRemote4, src: testRemote4, dstPort: 1234},
		{name: "connected-wrong-rport", remote: testRemote4, src: netip.AddrPortFrom(testRemote4.Addr(), 9), dstPort: 1234, wantErr: lneto.ErrMismatch},
		{name: "connected-wrong-ip", remote: testRemote4, src: spoof4, dstPort: 1234, wantErr: lneto.ErrMismatch},
		{name: "connected-wrong-lport", remote: testRemote4, src: testRemote4, dstPort: 999, wantErr: lneto.ErrMismatch},
		{name: "connected-no-ip-carrier", remote: testRemote4, src: spoof4, dstPort: 1234, noIP: true},
		{name: "connected6-match", remote: testRemote6, src: testRemote6, dstPort: 1234},
		{name: "connected6-wrong-ip", remote: testRemote6, src: spoof6, dstPort: 1234, wantErr: lneto.ErrMismatch},
		{name: "connected4-from-ip6", remote: testRemote4, src: testRemote6, dstPort: 1234, wantErr: lneto.ErrMismatch},
		{name: "connected-multicast-remote", remote: mcast, src: netip.AddrPortFrom(otherSrc.Addr(), mcast.Port()), dstPort: 1234},
		{name: "connected-broadcast-remote", remote: bcast, src: netip.AddrPortFrom(otherSrc.Addr(), bcast.Port()), dstPort: 1234},
		{name: "ranges-hit-last", addPorts: [2]uint16{2000, 10}, src: otherSrc, dstPort: 2009},
		{name: "ranges-hit-open-port", addPorts: [2]uint16{2000, 10}, src: otherSrc, dstPort: 1234},
		{name: "ranges-miss", addPorts: [2]uint16{2000, 10}, src: otherSrc, dstPort: 2010, wantErr: lneto.ErrMismatch},
		{name: "ranges-port-max", addPorts: [2]uint16{65535, 1}, src: otherSrc, dstPort: 65535},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, 256, 4)
			if err := h.Open(1234, tc.remote); err != nil {
				t.Fatal(err)
			}
			if tc.addPorts[1] != 0 {
				if err := h.AddLocalPorts(tc.addPorts[0], tc.addPorts[1]); err != nil {
					t.Fatal(err)
				} else if h.LocalPort() != 0 {
					t.Fatalf("LocalPort()=%d after AddLocalPorts, want 0", h.LocalPort())
				}
			} else if h.LocalPort() != 1234 {
				t.Fatalf("LocalPort()=%d, want 1234", h.LocalPort())
			}
			payload := []byte("hello")
			dst := netip.AddrPortFrom(testLocal4.Addr(), tc.dstPort)
			if tc.src.Addr().Is6() {
				dst = netip.AddrPortFrom(testLocal6.Addr(), tc.dstPort)
			}
			carrier, off := makeIPUDP(tc.src, dst, payload)
			if tc.noIP {
				carrier, off = carrier[off:], 0
			}
			err := h.Demux(carrier, off)
			if err != tc.wantErr {
				t.Fatalf("Demux err=%v, want %v", err, tc.wantErr)
			}
			var buf [16]byte
			n, lport, raddr, err := h.ReadNext(buf[:])
			if tc.wantErr != nil {
				if err != lneto.ErrExhausted || h.BufferedInput() != 0 {
					t.Fatalf("filtered datagram was queued: ReadNext err=%v", err)
				}
				return
			}
			wantRaddr := tc.src
			if tc.noIP {
				wantRaddr = netip.AddrPortFrom(netip.Addr{}, tc.src.Port())
			}
			if err != nil || string(buf[:n]) != string(payload) || lport != tc.dstPort || raddr != wantRaddr {
				t.Fatalf("ReadNext=(%q,%d,%v,%v), want (%q,%d,%v,nil)", buf[:n], lport, raddr, err, payload, tc.dstPort, wantRaddr)
			}
		})
	}
}

func TestHandler_DemuxMalformed(t *testing.T) {
	tests := []struct {
		name    string
		frame   []byte
		wantErr error
	}{
		{name: "short", frame: make([]byte, 7), wantErr: lneto.ErrTruncatedFrame},
		{name: "length-below-header", frame: setLength(makeUDPFrame(8080, 1234, nil), 7), wantErr: lneto.ErrInvalidLengthField},
		{name: "length-beyond-data", frame: setLength(makeUDPFrame(8080, 1234, []byte("ab")), 11), wantErr: lneto.ErrTruncatedFrame},
		{name: "trailing-padding-ignored", frame: append(makeUDPFrame(8080, 1234, []byte("ab")), 0, 0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, 256, 4)
			if err := h.Open(1234, netip.AddrPort{}); err != nil {
				t.Fatal(err)
			}
			err := h.Demux(tc.frame, 0)
			if err != tc.wantErr {
				t.Fatalf("Demux err=%v, want %v", err, tc.wantErr)
			}
			if err == nil && h.BufferedInputNext() != 2 {
				t.Fatalf("BufferedInputNext()=%d, want 2", h.BufferedInputNext())
			}
		})
	}
}

func setLength(frame []byte, length uint16) []byte {
	ufrm, _ := NewFrame(frame)
	ufrm.SetLength(length)
	return frame
}

func TestHandler_RxExhausted(t *testing.T) {
	tests := []struct {
		name      string
		bufSize   int
		queueSize int
		payloads  []int
		wantErrs  []error
	}{
		{name: "queue-full", bufSize: 256, queueSize: 2, payloads: []int{1, 1, 1}, wantErrs: []error{nil, nil, lneto.ErrExhausted}},
		{name: "ring-full", bufSize: 16, queueSize: 4, payloads: []int{10, 10, 6}, wantErrs: []error{nil, lneto.ErrExhausted, nil}},
		{name: "empty-dgram-needs-slot-only", bufSize: 16, queueSize: 3, payloads: []int{16, 0, 0}, wantErrs: []error{nil, nil, nil}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, tc.bufSize, tc.queueSize)
			if err := h.Open(1234, netip.AddrPort{}); err != nil {
				t.Fatal(err)
			}
			for i, size := range tc.payloads {
				err := h.Demux(makeUDPFrame(8080, 1234, make([]byte, size)), 0)
				if err != tc.wantErrs[i] {
					t.Fatalf("Demux[%d] err=%v, want %v", i, err, tc.wantErrs[i])
				}
			}
		})
	}
}

func TestHandler_ReadNext(t *testing.T) {
	h := newTestHandler(t, 64, 4)
	if err := h.Open(1234, netip.AddrPort{}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.ReadNext(nil); err != lneto.ErrExhausted {
		t.Fatalf("ReadNext on empty queue err=%v, want %v", err, lneto.ErrExhausted)
	}
	for _, msg := range []string{"discarded", "", "truncated", "ok"} {
		if err := h.Demux(makeUDPFrame(8080, 1234, []byte(msg)), 0); err != nil {
			t.Fatal(err)
		}
	}
	var buf [4]byte
	reads := []struct {
		buf  []byte
		want string
	}{
		{buf: nil, want: ""},        // Whole datagram discarded.
		{buf: buf[:], want: ""},     // Empty datagram returned as such.
		{buf: buf[:], want: "trun"}, // Remainder discarded.
		{buf: buf[:], want: "ok"},   // Next datagram intact after truncation.
	}
	for i, rd := range reads {
		if next := h.BufferedInputNext(); i > 0 && next < len(rd.want) {
			t.Fatalf("read %d: BufferedInputNext()=%d < %d", i, next, len(rd.want))
		}
		n, _, _, err := h.ReadNext(rd.buf)
		if err != nil || string(rd.buf[:n]) != rd.want {
			t.Fatalf("read %d: ReadNext=(%q,%v), want (%q,nil)", i, rd.buf[:n], err, rd.want)
		}
	}
	if h.BufferedInput() != 0 {
		t.Fatalf("BufferedInput()=%d after draining, want 0", h.BufferedInput())
	}
}

func TestHandler_WriteErrors(t *testing.T) {
	const bufSize = 256
	var other4 = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 9)
	tests := []struct {
		name     string
		mtu      uint16
		remote   netip.AddrPort // zero: unconnected.
		useWrite bool           // Write instead of WriteTo.
		lport    uint16
		raddr    netip.AddrPort
		size     int
		prefill  int // datagrams of size 1 queued before write.
		closed   bool
		wantErr  error
	}{
		{name: "writeto-ok", lport: 1234, raddr: other4, size: 10},
		{name: "writeto-empty-dgram", lport: 1234, raddr: other4, size: 0},
		{name: "write-connected-ok", remote: testRemote4, useWrite: true, size: 10},
		{name: "write-unconnected", useWrite: true, size: 10, wantErr: lneto.ErrZeroDestination},
		{name: "writeto-connected-same", remote: testRemote4, lport: 1234, raddr: testRemote4, size: 10},
		{name: "writeto-connected-other", remote: testRemote4, lport: 1234, raddr: other4, size: 10, wantErr: lneto.ErrMismatch},
		{name: "writeto-zero-port", lport: 1234, raddr: netip.AddrPortFrom(other4.Addr(), 0), size: 10, wantErr: lneto.ErrZeroDestination},
		{name: "writeto-invalid-addr", lport: 1234, size: 10, wantErr: lneto.ErrZeroDestination},
		{name: "writeto-foreign-lport", lport: 999, raddr: other4, size: 10, wantErr: lneto.ErrInvalidAddr},
		{name: "writeto-zero-lport", lport: 0, raddr: other4, size: 10, wantErr: lneto.ErrInvalidAddr},
		{name: "mtu4-max", mtu: 128, lport: 1234, raddr: other4, size: 128 - 28},
		{name: "mtu4-exceeded", mtu: 128, lport: 1234, raddr: other4, size: 128 - 27, wantErr: lneto.ErrShortBuffer},
		{name: "mtu6-max", mtu: 128, lport: 1234, raddr: testRemote6, size: 128 - 48},
		{name: "mtu6-exceeded", mtu: 128, lport: 1234, raddr: testRemote6, size: 128 - 47, wantErr: lneto.ErrShortBuffer},
		{name: "exceeds-txbuf", lport: 1234, raddr: other4, size: bufSize + 1, wantErr: lneto.ErrShortBuffer},
		{name: "queue-full", lport: 1234, raddr: other4, size: 1, prefill: 4, wantErr: lneto.ErrExhausted},
		{name: "ring-full", lport: 1234, raddr: other4, size: bufSize - 1, prefill: 2, wantErr: lneto.ErrExhausted},
		{name: "closed", lport: 1234, raddr: other4, size: 1, closed: true, wantErr: net.ErrClosed},
		{name: "write-closed", remote: testRemote4, useWrite: true, size: 1, closed: true, wantErr: net.ErrClosed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mtu == 0 {
				tc.mtu = ethernet.MaxMTU
			}
			var h Handler
			err := h.Configure(Config{RxBuf: make([]byte, bufSize), TxBuf: make([]byte, bufSize), RxQueueSize: 4, TxQueueSize: 4, MTU: tc.mtu})
			if err != nil {
				t.Fatal(err)
			} else if err = h.Open(1234, tc.remote); err != nil {
				t.Fatal(err)
			}
			dst := tc.raddr
			if tc.useWrite || !dst.IsValid() {
				dst = other4
			}
			if tc.remote.IsValid() {
				dst = tc.remote
			}
			for range tc.prefill {
				if _, err := h.WriteTo([]byte{1}, 1234, dst); err != nil {
					t.Fatal("prefill:", err)
				}
			}
			if tc.closed {
				h.Close()
			}
			payload := make([]byte, tc.size)
			var n int
			if tc.useWrite {
				n, err = h.Write(payload)
			} else {
				n, err = h.WriteTo(payload, tc.lport, tc.raddr)
			}
			if err != tc.wantErr {
				t.Fatalf("write err=%v, want %v", err, tc.wantErr)
			} else if err != nil {
				if n != 0 {
					t.Fatalf("failed write returned n=%d", n)
				}
				return
			} else if n != tc.size {
				t.Fatalf("write n=%d, want %d", n, tc.size)
			}
			// Datagram must be emitted last with its size.
			var carrier [2048]byte
			var got int
			for range tc.prefill + 1 {
				got, err = h.Encapsulate(carrier[:], -1, 0)
				if err != nil {
					t.Fatal(err)
				}
			}
			if got != sizeHeader+tc.size {
				t.Fatalf("Encapsulate n=%d, want %d", got, sizeHeader+tc.size)
			}
		})
	}
}

func TestHandler_EncapsulateHeaders(t *testing.T) {
	var (
		dst4 = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 9)
		dst6 = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::9"), 99)
	)
	tests := []struct {
		name     string
		addPorts [2]uint16
		lport    uint16
		raddr    netip.AddrPort
		noIP     bool
		wantErr  error
	}{
		{name: "ipv4", lport: 1234, raddr: dst4},
		{name: "ipv6", lport: 1234, raddr: dst6},
		{name: "no-ip-carrier", lport: 1234, raddr: dst4, noIP: true},
		{name: "range-port", addPorts: [2]uint16{2000, 10}, lport: 2005, raddr: dst4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, 256, 4)
			if err := h.Open(1234, netip.AddrPort{}); err != nil {
				t.Fatal(err)
			}
			if tc.addPorts[1] != 0 {
				if err := h.AddLocalPorts(tc.addPorts[0], tc.addPorts[1]); err != nil {
					t.Fatal(err)
				}
			}
			payload := []byte("payload")
			if _, err := h.WriteTo(payload, tc.lport, tc.raddr); err != nil {
				t.Fatal(err)
			}
			carrier, off := makeIPCarrier(tc.raddr.Addr(), 64)
			ipOff := 0
			if tc.noIP {
				carrier, off, ipOff = carrier[off:], 0, -1
			}
			n, err := h.Encapsulate(carrier, ipOff, off)
			if err != tc.wantErr {
				t.Fatalf("Encapsulate err=%v, want %v", err, tc.wantErr)
			} else if n != sizeHeader+len(payload) {
				t.Fatalf("Encapsulate n=%d, want %d", n, sizeHeader+len(payload))
			}
			ufrm, _ := NewFrame(carrier[off : off+n])
			if ufrm.SourcePort() != tc.lport || ufrm.DestinationPort() != tc.raddr.Port() ||
				int(ufrm.Length()) != n || !internal.BytesEqual(ufrm.Payload(), payload) {
				t.Fatalf("bad frame: src=%d dst=%d len=%d payload=%q", ufrm.SourcePort(), ufrm.DestinationPort(), ufrm.Length(), ufrm.Payload())
			}
			if tc.noIP {
				return
			}
			_, dstIP, _, _, _ := internal.GetIPAddr(carrier)
			if !internal.BytesEqual(dstIP, tc.raddr.Addr().AsSlice()) {
				t.Fatalf("IP destination %v, want %v", dstIP, tc.raddr.Addr())
			}
		})
	}
}

// TestHandler_EncapsulateDiscardsOversized checks a datagram too large for the carrier is dropped instead of stalling the queue.
func TestHandler_EncapsulateDiscardsOversized(t *testing.T) {
	const carrierSize = 32
	h := newTestHandler(t, 256, 4)
	if err := h.Open(1234, testRemote4); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{make([]byte, carrierSize), []byte("small")} {
		if _, err := h.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	var buf [carrierSize]byte
	n, err := h.Encapsulate(buf[:], -1, 0)
	if n != 0 || err != lneto.ErrShortBuffer {
		t.Fatalf("Encapsulate oversized=(%d,%v), want (0,%v)", n, err, lneto.ErrShortBuffer)
	}
	n, err = h.Encapsulate(buf[:], -1, 0)
	if err != nil || n != sizeHeader+len("small") {
		t.Fatalf("Encapsulate next=(%d,%v), want (%d,nil)", n, err, sizeHeader+len("small"))
	}
}

func TestHandler_AddLocalPorts(t *testing.T) {
	tests := []struct {
		name    string
		remote  netip.AddrPort
		notOpen bool
		start   uint16
		n       uint16
		wantErr error
	}{
		{name: "ok", start: 2000, n: 10},
		{name: "port-max", start: 65535, n: 1},
		{name: "overflow", start: 65535, n: 2, wantErr: lneto.ErrInvalidConfig},
		{name: "zero-n", start: 2000, n: 0, wantErr: lneto.ErrInvalidConfig},
		{name: "zero-start", start: 0, n: 10, wantErr: lneto.ErrInvalidConfig},
		{name: "connected", remote: testRemote4, start: 2000, n: 10, wantErr: lneto.ErrInvalidConfig},
		{name: "not-open", notOpen: true, start: 2000, n: 10, wantErr: net.ErrClosed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, 64, 1)
			if !tc.notOpen {
				if err := h.Open(1234, tc.remote); err != nil {
					t.Fatal(err)
				}
			}
			err := h.AddLocalPorts(tc.start, tc.n)
			if err != tc.wantErr {
				t.Fatalf("AddLocalPorts err=%v, want %v", err, tc.wantErr)
			}
			wantLport := uint16(1234)
			if tc.wantErr == nil {
				wantLport = 0
			} else if tc.notOpen {
				wantLport = 0
			}
			if h.LocalPort() != wantLport {
				t.Fatalf("LocalPort()=%d, want %d", h.LocalPort(), wantLport)
			}
		})
	}
}

// TestHandler_Lifecycle runs operation sequences and observes their errors, open and recyclable state.
func TestHandler_Lifecycle(t *testing.T) {
	type op struct {
		do      string // open, openc, close, abort, write, demux, encap, read, configure.
		wantErr error
		wantN   int // encap only.
	}
	tests := []struct {
		name           string
		ops            []op
		wantOpen       bool
		wantRecyclable bool
		wantNewConnID  bool
	}{
		{name: "configured", wantRecyclable: true},
		{name: "open", ops: []op{{do: "open"}}, wantOpen: true, wantNewConnID: true},
		{name: "open-twice", ops: []op{{do: "open"}, {do: "open", wantErr: errStillOpen}}, wantOpen: true, wantNewConnID: true},
		{name: "zero-lport", ops: []op{{do: "open0", wantErr: lneto.ErrZeroSource}}, wantRecyclable: true},
		{name: "zero-rport", ops: []op{{do: "openrp0", wantErr: lneto.ErrZeroDestination}}, wantRecyclable: true},
		{name: "close-idle", ops: []op{{do: "open"}, {do: "close"}}, wantRecyclable: true, wantNewConnID: true},
		{name: "close-ends-node", ops: []op{{do: "open"}, {do: "close"}, {do: "encap", wantErr: net.ErrClosed}, {do: "demux", wantErr: net.ErrClosed}}, wantRecyclable: true, wantNewConnID: true},
		{name: "close-flushes-tx", ops: []op{{do: "open"}, {do: "write"}, {do: "close"}, {do: "write", wantErr: net.ErrClosed}}, wantNewConnID: true},
		{name: "close-drops-rx-while-flushing", ops: []op{{do: "open"}, {do: "write"}, {do: "close"}, {do: "demux", wantErr: lneto.ErrPacketDrop}}, wantNewConnID: true},
		{name: "close-flushed", ops: []op{{do: "open"}, {do: "write"}, {do: "close"}, {do: "encap", wantN: sizeHeader + 1}, {do: "encap", wantErr: net.ErrClosed}}, wantRecyclable: true, wantNewConnID: true},
		{name: "close-reads-drain", ops: []op{{do: "open"}, {do: "demux"}, {do: "close"}, {do: "read"}, {do: "read", wantErr: net.ErrClosed}}, wantRecyclable: true, wantNewConnID: true},
		{name: "reopen-after-close", ops: []op{{do: "open"}, {do: "write"}, {do: "close"}, {do: "open"}, {do: "write"}, {do: "encap", wantN: sizeHeader + 1}, {do: "encap"}}, wantOpen: true, wantNewConnID: true},
		{name: "abort", ops: []op{{do: "open"}, {do: "write"}, {do: "abort"}, {do: "encap", wantErr: net.ErrClosed}, {do: "read", wantErr: net.ErrClosed}}, wantRecyclable: true, wantNewConnID: true},
		{name: "configure-aborts", ops: []op{{do: "open"}, {do: "write"}, {do: "configure"}}, wantRecyclable: true, wantNewConnID: true},
		{name: "idle-open-encap", ops: []op{{do: "open"}, {do: "encap"}, {do: "read", wantErr: lneto.ErrExhausted}}, wantOpen: true, wantNewConnID: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, 64, 4)
			id0 := h.ConnectionID().Load()
			for i, o := range tc.ops {
				var err error
				var n int
				switch o.do {
				case "open":
					err = h.Open(1234, testRemote4)
				case "open0":
					err = h.Open(0, testRemote4)
				case "openrp0":
					err = h.Open(1234, netip.AddrPortFrom(testRemote4.Addr(), 0))
				case "close":
					h.Close()
				case "abort":
					h.Abort()
				case "configure":
					err = h.Configure(Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: ethernet.MaxMTU})
				case "write":
					_, err = h.Write([]byte{1})
				case "demux":
					err = h.Demux(makeUDPFrame(testRemote4.Port(), 1234, []byte{1}), 0)
				case "encap":
					var buf [64]byte
					n, err = h.Encapsulate(buf[:], -1, 0)
				case "read":
					var buf [8]byte
					_, _, _, err = h.ReadNext(buf[:])
				default:
					t.Fatalf("unknown op %q", o.do)
				}
				if err != o.wantErr || n != o.wantN {
					t.Fatalf("op %d %q=(%d,%v), want (%d,%v)", i, o.do, n, err, o.wantN, o.wantErr)
				}
			}
			if h.IsOpen() != tc.wantOpen {
				t.Errorf("IsOpen()=%v, want %v", h.IsOpen(), tc.wantOpen)
			}
			if h.IsRecyclable() != tc.wantRecyclable {
				t.Errorf("IsRecyclable()=%v, want %v", h.IsRecyclable(), tc.wantRecyclable)
			}
			if gotNew := h.ConnectionID().Load() != id0; gotNew != tc.wantNewConnID {
				t.Errorf("connection ID changed=%v, want %v", gotNew, tc.wantNewConnID)
			}
		})
	}
}
