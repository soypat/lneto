package udp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
)

// makeUDPFrame builds a minimal UDP frame with the given ports and payload.
func makeUDPFrame(src, dst uint16, payload []byte) []byte {
	buf := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(buf[0:2], src)
	binary.BigEndian.PutUint16(buf[2:4], dst)
	binary.BigEndian.PutUint16(buf[4:6], uint16(8+len(payload)))
	copy(buf[8:], payload)
	return buf
}

func newTestConn(t *testing.T) *Conn {
	t.Helper()
	var conn Conn
	err := conn.Configure(ConnConfig{
		RxBuf:       make([]byte, 256),
		TxBuf:       make([]byte, 256),
		RxQueueSize: 4,
		TxQueueSize: 4,
		RWBackoff:   backoffYield,
		MTU:         ethernet.MaxMTU,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = conn.Open(1234, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080))
	if err != nil {
		t.Fatal(err)
	}
	return &conn
}

func TestConn_WriteEncapsulateRoundtrip(t *testing.T) {
	conn := newTestConn(t)
	payload := []byte("hello udp")
	n, err := conn.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) {
		t.Fatalf("wrote %d, want %d", n, len(payload))
	}

	var buf [128]byte
	n, err = conn.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantLen := 8 + len(payload) // UDP header + payload
	if n != wantLen {
		t.Fatalf("encapsulated %d, want %d", n, wantLen)
	}
	ufrm, err := NewFrame(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if !internal.BytesEqual(ufrm.Payload(), payload) {
		t.Fatalf("encapsulated payload mismatch")
	}

	// No more data pending.
	n, err = conn.Encapsulate(buf[:], -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("expected no pending data, got %d", n)
	}
}

func TestConn_DemuxReadRoundtrip(t *testing.T) {
	conn := newTestConn(t)
	payload := []byte("incoming datagram")
	frame := makeUDPFrame(8080, 1234, payload) // remote:8080 -> local:1234
	err := conn.Demux(frame, 0)
	if err != nil {
		t.Fatal(err)
	}

	var buf [64]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) {
		t.Fatalf("read %d, want %d", n, len(payload))
	}
	if !internal.BytesEqual(buf[:n], payload) {
		t.Fatal("read data mismatch")
	}
}

func TestConn_MultipleDatagrams(t *testing.T) {
	conn := newTestConn(t)
	messages := []string{"first", "second", "third"}
	for _, msg := range messages {
		frame := makeUDPFrame(8080, 1234, []byte(msg))
		err := conn.Demux(frame, 0)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Read back in order.
	var buf [64]byte
	for _, want := range messages {
		n, err := conn.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		got := string(buf[:n])
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestConn_ReadTruncates(t *testing.T) {
	conn := newTestConn(t)
	payload := []byte("a_longer_datagram")
	frame := makeUDPFrame(8080, 1234, payload)
	err := conn.Demux(frame, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Read into small buffer: truncates, discards remainder.
	var buf [4]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != len(buf) {
		t.Fatalf("read %d, want %d", n, len(buf))
	}
	if !internal.BytesEqual(buf[:], payload[:4]) {
		t.Fatal("truncated data mismatch")
	}

	// Next Demux+Read should work cleanly after truncation.
	payload2 := []byte("ok")
	frame2 := makeUDPFrame(8080, 1234, payload2)
	err = conn.Demux(frame2, 0)
	if err != nil {
		t.Fatal(err)
	}
	var buf2 [64]byte
	n, err = conn.Read(buf2[:])
	if err != nil {
		t.Fatal(err)
	}
	if !internal.BytesEqual(buf2[:n], payload2) {
		t.Fatal("post-truncation read mismatch")
	}
}

func TestConn_DemuxExhausted(t *testing.T) {
	conn := newTestConn(t) // queue size 4
	for i := range 4 {
		frame := makeUDPFrame(8080, 1234, []byte{byte(i)})
		err := conn.Demux(frame, 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	// 5th should fail.
	frame := makeUDPFrame(8080, 1234, []byte{0xff})
	err := conn.Demux(frame, 0)
	if err == nil {
		t.Fatal("expected error on exhausted rx queue")
	}
}

// Writes after Close are refused also while datagrams written before are yet to be sent.
// They were queued and sent, so a writer could hold the connection open. lfuzzo found.
func TestConn_ClosedBehavior(t *testing.T) {
	for _, tc := range []struct {
		name      string
		unsent    []string // Written before Close.
		wantDemux error
	}{
		{"idle", nil, net.ErrClosed},
		{"unsent", []string{"before"}, lneto.ErrPacketDrop},
	} {
		conn := newTestConn(t)
		for _, dgram := range tc.unsent {
			if _, err := conn.Write([]byte(dgram)); err != nil {
				t.Fatal(err)
			}
		}
		conn.Close()
		if _, err := conn.Write([]byte("after")); err != net.ErrClosed {
			t.Errorf("%s: Write got %v", tc.name, err)
		}
		if err := conn.WriteTo([]byte("after"), conn.LocalPort(), conn.RemoteAddrPort()); err != net.ErrClosed {
			t.Errorf("%s: WriteTo got %v", tc.name, err)
		}
		if err := conn.Demux([]byte("data"), 0); err != tc.wantDemux {
			t.Errorf("%s: Demux got %v, want %v", tc.name, err, tc.wantDemux)
		}
		var buf [64]byte
		for _, want := range tc.unsent {
			if n, err := conn.Encapsulate(buf[:], -1, 0); err != nil || string(buf[sizeHeader:max(n, sizeHeader)]) != want {
				t.Errorf("%s: want datagram written before Close sent, got %d, %v", tc.name, n, err)
			}
		}
		if n, _ := conn.Encapsulate(buf[:], -1, 0); n != 0 {
			t.Errorf("%s: sent %d octets after the datagrams written before Close", tc.name, n)
		}
	}
}

func TestConn_EncapsulateMultiple(t *testing.T) {
	conn := newTestConn(t)
	msgs := []string{"aaa", "bbb"}
	for _, msg := range msgs {
		_, err := conn.Write([]byte(msg))
		if err != nil {
			t.Fatal(err)
		}
	}

	var buf [128]byte
	for _, want := range msgs {
		n, err := conn.Encapsulate(buf[:], -1, 0)
		if err != nil {
			t.Fatal(err)
		}
		ufrm, err := NewFrame(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		got := string(ufrm.Payload())
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// TestConn_OversizedDatagramStallsQueue checks that Write rejects a datagram
// that would exceed the MTU, so it never reaches the tx queue where it would
// wedge the datagrams queued behind it (Encapsulate is passed an MTU-bound buffer).
func TestConn_OversizedDatagramStallsQueue(t *testing.T) {
	const (
		mtu         = 92
		carrierSize = mtu - 20 // UDP frame budget after IPv4 header.
	)
	var conn Conn
	err := conn.Configure(ConnConfig{
		RxBuf:       make([]byte, 256),
		TxBuf:       make([]byte, 256),
		RxQueueSize: 4,
		TxQueueSize: 4,
		RWBackoff:   backoffYield,
		MTU:         mtu,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = conn.Open(1234, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080))
	if err != nil {
		t.Fatal(err)
	}
	maxPayload := make([]byte, carrierSize-sizeHeader)
	oversized := make([]byte, len(maxPayload)+1)
	_, err = conn.Write(oversized)
	if err == nil {
		t.Fatal("expected error writing datagram exceeding MTU")
	}
	small := []byte("small")
	for _, payload := range [][]byte{maxPayload, small} {
		_, err = conn.Write(payload)
		if err != nil {
			t.Fatal(err)
		}
	}

	var buf [carrierSize]byte
	for _, want := range [][]byte{maxPayload, small} {
		n, err := conn.Encapsulate(buf[:], -1, 0)
		if err != nil {
			t.Fatal(err)
		} else if n == 0 {
			t.Fatal("datagram never sent: tx queue stalled")
		}
		ufrm, err := NewFrame(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		got := ufrm.Payload()
		if !internal.BytesEqual(got, want) {
			t.Fatalf("got payload of length %d, want length %d", len(got), len(want))
		}
	}
}

// makeIPv4UDPCarrier builds a minimal IPv4 header from src followed by a UDP frame.
func makeIPv4UDPCarrier(src [4]byte, sport, dport uint16, payload []byte) []byte {
	carrier := make([]byte, 20, 20+8+len(payload))
	carrier[0] = 0x45 // IPv4, IHL=5.
	copy(carrier[12:16], src[:])
	return append(carrier, makeUDPFrame(sport, dport, payload)...)
}

func TestConn_FrameOffset(t *testing.T) {
	conn := newTestConn(t)
	carrier := makeIPv4UDPCarrier([4]byte{10, 0, 0, 1}, 8080, 1234, []byte("hi"))
	err := conn.Demux(carrier, 20)
	if err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hi" {
		t.Fatalf("got %q, want %q", string(buf[:n]), "hi")
	}
}

func backoffYield(backoffs uint) time.Duration {
	return lneto.BackoffFlagGosched
}

// TestConn_MTUBounds checks Configure accepts every MTU that fits an IPv6 and UDP
// header, and that Write limits payloads by the IP family of the remote address.
func TestConn_MTUBounds(t *testing.T) {
	var (
		addr4 = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080)
		addr6 = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 8080)
	)
	tests := []struct {
		name          string
		mtu           uint16
		raddr         netip.AddrPort
		maxPayload    int
		wantConfigErr bool
	}{
		{name: "zero", mtu: 0, wantConfigErr: true},
		{name: "below-ipv6-udp-headers", mtu: 47, wantConfigErr: true},
		{name: "ipv6-udp-headers-only", mtu: 48, wantConfigErr: true},
		{name: "ipv6-min-payload", mtu: 49, raddr: addr6, maxPayload: 1},
		{name: "ethernet-min-ipv4", mtu: ethernet.MinimumMTU, raddr: addr4, maxPayload: ethernet.MinimumMTU - 28},
		{name: "ethernet-min-ipv6", mtu: ethernet.MinimumMTU, raddr: addr6, maxPayload: ethernet.MinimumMTU - 48},
		{name: "max-ipv4", mtu: 65535, raddr: addr4, maxPayload: 65535 - 28},
		{name: "max-ipv6", mtu: 65535, raddr: addr6, maxPayload: 65535 - 48},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var conn Conn
			err := conn.Configure(ConnConfig{
				RxBuf:       make([]byte, 256),
				TxBuf:       make([]byte, 1<<16), // Larger than any payload so only the MTU limits Write.
				RxQueueSize: 4,
				TxQueueSize: 4,
				RWBackoff:   backoffYield,
				MTU:         tc.mtu,
			})
			if tc.wantConfigErr {
				if err == nil {
					t.Fatalf("Configure(MTU=%d) succeeded, want error", tc.mtu)
				}
				return
			} else if err != nil {
				t.Fatalf("Configure(MTU=%d): %v", tc.mtu, err)
			}
			err = conn.Open(1234, tc.raddr)
			if err != nil {
				t.Fatal(err)
			}
			_, err = conn.Write(make([]byte, tc.maxPayload+1))
			if err != lneto.ErrShortBuffer {
				t.Fatalf("Write(%d) got err=%v, want %v", tc.maxPayload+1, err, lneto.ErrShortBuffer)
			}
			n, err := conn.Write(make([]byte, tc.maxPayload))
			if err != nil || n != tc.maxPayload {
				t.Fatalf("Write(%d) got n=%d err=%v", tc.maxPayload, n, err)
			}
		})
	}
}

// TestConn_MTUReopenFamily checks the payload limit is recomputed from the MTU
// when a conn is reopened to a remote of a different IP family.
func TestConn_MTUReopenFamily(t *testing.T) {
	const mtu = ethernet.MaxMTU
	conn := newTestConnBuf(t, mtu, 2048)
	payload := make([]byte, mtu-28) // Fits IPv4, exceeds IPv6 by 20 bytes.
	err := conn.Open(1234, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080))
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write(payload)
	if err != nil {
		t.Fatal("IPv4 write:", err)
	}
	conn.Close()
	conn.Abort()
	err = conn.Open(1234, netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 8080))
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write(payload)
	if err != lneto.ErrShortBuffer {
		t.Fatalf("IPv6 write got err=%v, want %v", err, lneto.ErrShortBuffer)
	}
	_, err = conn.Write(payload[:mtu-48])
	if err != nil {
		t.Fatal("IPv6 write:", err)
	}
}

// TestConn_WriteExceedsTxBuf checks a datagram within MTU but larger than TxBuf
// fails permanently instead of retrying forever.
func TestConn_WriteExceedsTxBuf(t *testing.T) {
	const bufSize = 64
	conn := newTestConnBuf(t, ethernet.MaxMTU, bufSize)
	err := conn.Open(1234, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetWriteDeadline(time.Now().Add(time.Second)) // Regression fails instead of hanging.
	_, err = conn.Write(make([]byte, bufSize+1))
	if err != lneto.ErrShortBuffer {
		t.Fatalf("Write(%d) got err=%v, want %v", bufSize+1, err, lneto.ErrShortBuffer)
	}
	n, err := conn.Write(make([]byte, bufSize))
	if err != nil || n != bufSize {
		t.Fatalf("Write(%d) got n=%d err=%v", bufSize, n, err)
	}
}

// TestConn_DemuxRemoteFilter checks which sources a conn accepts given its remote.
func TestConn_DemuxRemoteFilter(t *testing.T) {
	var (
		remote    = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080)
		mcast     = netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 251}), 5353)
		srcRemote = [4]byte{10, 0, 0, 1}
		srcOther  = [4]byte{10, 0, 0, 9}
	)
	tests := []struct {
		name    string
		remote  netip.AddrPort
		src     [4]byte
		sport   uint16
		noIP    bool // Demux at offset 0: source IP unknown.
		wantErr error
	}{
		{name: "connected-match", remote: remote, src: srcRemote, sport: 8080},
		{name: "connected-other-ip", remote: remote, src: srcOther, sport: 8080, wantErr: lneto.ErrMismatch},
		{name: "connected-other-port", remote: remote, src: srcRemote, sport: 9999, wantErr: lneto.ErrMismatch},
		{name: "connected-no-ip-header", remote: remote, sport: 8080, noIP: true},
		{name: "connected-no-ip-header-other-port", remote: remote, sport: 9999, noIP: true, wantErr: lneto.ErrMismatch},
		{name: "multicast-unicast-reply", remote: mcast, src: srcOther, sport: 5353},
		{name: "multicast-other-port", remote: mcast, src: srcOther, sport: 9999, wantErr: lneto.ErrMismatch},
		{name: "unconnected-any", src: srcOther, sport: 9999},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConnBuf(t, ethernet.MaxMTU, 256)
			err := conn.Open(1234, tc.remote)
			if err != nil {
				t.Fatal(err)
			}
			if tc.noIP {
				err = conn.Demux(makeUDPFrame(tc.sport, 1234, []byte("x")), 0)
			} else {
				err = conn.Demux(makeIPv4UDPCarrier(tc.src, tc.sport, 1234, []byte("x")), 20)
			}
			if err != tc.wantErr {
				t.Fatalf("Demux got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestConn_DemuxErrors checks Demux error precedence and malformed carriers on a
// conn opened on port 1234 to 10.0.0.1:8080 with a queue of 4.
func TestConn_DemuxErrors(t *testing.T) {
	var (
		srcRemote = [4]byte{10, 0, 0, 1}
		srcOther  = [4]byte{10, 0, 0, 9}
		payload   = []byte("x")
	)
	v4Short := makeIPv4UDPCarrier(srcRemote, 8080, 1234, payload)[12:] // 8 byte "IP header" with v4 nibble.
	v4Short[0] = 0x45
	v6Short := makeIPv4UDPCarrier(srcRemote, 8080, 1234, payload)
	v6Short[0] = 0x60 // 20 byte "IP header" with v6 nibble.
	tests := []struct {
		name    string
		fill    int // datagrams queued from remote before the one under test.
		carrier []byte
		off     int
		wantErr error
	}{
		{name: "full-other-port", fill: 4, carrier: makeIPv4UDPCarrier(srcRemote, 8080, 4321, payload), off: 20, wantErr: lneto.ErrMismatch},
		{name: "full-other-ip", fill: 4, carrier: makeIPv4UDPCarrier(srcOther, 8080, 1234, payload), off: 20, wantErr: lneto.ErrMismatch},
		{name: "full-other-rport", fill: 4, carrier: makeIPv4UDPCarrier(srcRemote, 9999, 1234, payload), off: 20, wantErr: lneto.ErrMismatch},
		{name: "full-match", fill: 4, carrier: makeIPv4UDPCarrier(srcRemote, 8080, 1234, payload), off: 20, wantErr: lneto.ErrExhausted},
		{name: "ipv4-header-short", carrier: v4Short, off: 8, wantErr: lneto.ErrTruncatedFrame},
		{name: "ipv6-header-short", carrier: v6Short, off: 20, wantErr: lneto.ErrTruncatedFrame},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConn(t)
			for range tc.fill {
				err := conn.Demux(makeIPv4UDPCarrier(srcRemote, 8080, 1234, payload), 20)
				if err != nil {
					t.Fatal("fill:", err)
				}
			}
			err := conn.Demux(tc.carrier, tc.off)
			if err != tc.wantErr {
				t.Fatalf("Demux got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestConnHandle_Stale checks a handle stops acting on its Conn once the connection
// it was taken on ends, while the Conn itself serves its new connection.
func TestConnHandle_Stale(t *testing.T) {
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 8080)
	closeUnread := func(c *Conn) error {
		if err := c.Demux(makeUDPFrame(8080, 1234, []byte("x")), 0); err != nil {
			return err
		}
		return c.Close()
	}
	tests := []struct {
		name       string
		end        func(c *Conn) error // ends handle's connection; nil keeps it.
		wantOK     bool
		wantClosed bool
	}{
		{name: "live", wantOK: true},
		{name: "close", end: func(c *Conn) error { return c.Close() }, wantOK: true, wantClosed: true}, // Close is not a new connection.
		{name: "close-unread", end: closeUnread, wantOK: true},                                         // Datagram left to read.
		{name: "abort", end: func(c *Conn) error { c.Abort(); return nil }, wantClosed: true},
		{name: "abort-reopen", end: func(c *Conn) error { c.Abort(); return c.Open(1234, raddr) }, wantClosed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConn(t)
			h := conn.HandleWith(tc.name)
			if tc.end != nil {
				if err := tc.end(conn); err != nil {
					t.Fatal(err)
				}
			}
			if h.IsValid() != tc.wantOK {
				t.Fatalf("IsValid got %v, want %v", h.IsValid(), tc.wantOK)
			} else if h.IsClosed() != tc.wantClosed {
				t.Fatalf("IsClosed got %v, want %v", h.IsClosed(), tc.wantClosed)
			} else if h.UserData() != tc.name {
				t.Fatalf("UserData got %v", h.UserData())
			}
			if tc.wantOK {
				return
			}
			var buf [8]byte
			if err := h.SetDeadline(time.Now().Add(time.Second)); err != net.ErrClosed {
				t.Errorf("SetDeadline got %v", err)
			}
			if _, err := h.Write(buf[:]); err != net.ErrClosed {
				t.Errorf("Write got %v", err)
			}
			if err := h.WriteTo(buf[:], 1234, raddr); err != net.ErrClosed {
				t.Errorf("WriteTo got %v", err)
			}
			if _, err := h.Read(buf[:]); err != net.ErrClosed {
				t.Errorf("Read got %v", err)
			}
			if err := h.Close(); err != net.ErrClosed {
				t.Errorf("Close got %v", err)
			}
			if h.LocalPort() != 0 || h.RemoteAddrPort().IsValid() {
				t.Errorf("stale handle addr got port=%d remote=%v", h.LocalPort(), h.RemoteAddrPort())
			}
			if conn.IsTxClosed() {
				return // Aborted only: nothing to check on Conn.
			}
			if _, err := conn.Write(buf[:]); err != nil {
				t.Errorf("reopened Conn Write got %v", err) // Stale Close must not have closed it.
			}
		})
	}
}

func newTestConnBuf(t *testing.T, mtu uint16, bufSize int) *Conn {
	t.Helper()
	var conn Conn
	err := conn.Configure(ConnConfig{
		RxBuf:       make([]byte, bufSize),
		TxBuf:       make([]byte, bufSize),
		RxQueueSize: 4,
		TxQueueSize: 4,
		RWBackoff:   backoffYield,
		MTU:         mtu,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &conn
}
