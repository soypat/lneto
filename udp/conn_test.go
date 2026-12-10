package udp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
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

func backoffYield(backoffs uint) time.Duration {
	return lneto.BackoffFlagGosched
}

func newTestConnBuf(t *testing.T, mtu uint16, bufSize int) *Conn {
	t.Helper()
	var conn Conn
	err := conn.Configure(Config{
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

// newTestConn returns a conn connected from testLocal4 to testRemote4.
func newTestConn(t *testing.T) *Conn {
	t.Helper()
	conn := newTestConnBuf(t, ethernet.MaxMTU, 256)
	err := conn.Open(testLocal4, testRemote4)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestConn_ConfigureRequiresBackoff(t *testing.T) {
	var conn Conn
	err := conn.Configure(Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, MTU: ethernet.MaxMTU})
	if err != lneto.ErrMissingHALConfig {
		t.Fatalf("Configure without backoff err=%v, want %v", err, lneto.ErrMissingHALConfig)
	}
}

func TestConn_WriteEncapsulateRoundtrip(t *testing.T) {
	conn := newTestConn(t)
	payload := []byte("hello udp")
	n, err := conn.Write(payload)
	if err != nil {
		t.Fatal(err)
	} else if n != len(payload) {
		t.Fatalf("wrote %d, want %d", n, len(payload))
	}
	carrier, off := makeIPCarrier(testRemote4.Addr(), 128)
	n, err = conn.Encapsulate(carrier, 0, off)
	if err != nil {
		t.Fatal(err)
	} else if n != sizeHeader+len(payload) {
		t.Fatalf("encapsulated %d, want %d", n, sizeHeader+len(payload))
	}
	ufrm, _ := NewFrame(carrier[off : off+n])
	if !internal.BytesEqual(ufrm.Payload(), payload) {
		t.Fatalf("encapsulated payload mismatch")
	} else if ufrm.SourcePort() != testLocal4.Port() || ufrm.DestinationPort() != testRemote4.Port() {
		t.Fatalf("ports %d->%d, want %d->%d", ufrm.SourcePort(), ufrm.DestinationPort(), testLocal4.Port(), testRemote4.Port())
	}
	_, dstIP, _, _, _ := internal.GetIPAddr(carrier)
	if !internal.BytesEqual(dstIP, testRemote4.Addr().AsSlice()) {
		t.Fatalf("IP destination %v, want %v", dstIP, testRemote4.Addr())
	}
	n, err = conn.Encapsulate(carrier, 0, off)
	if err != nil || n != 0 {
		t.Fatalf("expected no pending data, got (%d,%v)", n, err)
	}
}

func TestConn_DemuxReadOrder(t *testing.T) {
	conn := newTestConn(t)
	messages := []string{"first", "second", "third"}
	for _, msg := range messages {
		carrier, off := makeIPUDP(testRemote4, testLocal4, []byte(msg))
		if err := conn.Demux(carrier, off); err != nil {
			t.Fatal(err)
		}
	}
	var buf [64]byte
	for _, want := range messages {
		n, err := conn.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		} else if got := string(buf[:n]); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestConn_ReadTruncates(t *testing.T) {
	conn := newTestConn(t)
	payload := []byte("a_longer_datagram")
	for _, p := range [][]byte{payload, []byte("ok")} {
		if err := conn.Demux(makeUDPFrame(testRemote4.Port(), testLocal4.Port(), p), 0); err != nil {
			t.Fatal(err)
		}
	}
	var buf [4]byte
	n, err := conn.Read(buf[:])
	if err != nil || !internal.BytesEqual(buf[:n], payload[:4]) {
		t.Fatalf("Read=(%q,%v), want (%q,nil)", buf[:n], err, payload[:4])
	}
	n, err = conn.Read(buf[:])
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("post-truncation Read=(%q,%v), want (\"ok\",nil)", buf[:n], err)
	}
}

// TestConn_Unconnected checks a conn opened without remote receives from any peer and sends with WriteTo.
func TestConn_Unconnected(t *testing.T) {
	conn := newTestConnBuf(t, ethernet.MaxMTU, 256)
	if err := conn.Open(testLocal4, netip.AddrPort{}); err != nil {
		t.Fatal(err)
	}
	if got := conn.LocalAddr(); got != testLocal4 {
		t.Fatalf("LocalAddr()=%v, want %v", got, testLocal4)
	} else if got := conn.LocalPort(); got != testLocal4.Port() {
		t.Fatalf("LocalPort()=%d, want %d", got, testLocal4.Port())
	} else if got := conn.RemoteAddrPort(); got.IsValid() {
		t.Fatalf("RemoteAddrPort()=%v, want zero", got)
	}
	peers := []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 5}), 100),
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 6}), 200),
	}
	for _, peer := range peers {
		carrier, off := makeIPUDP(peer, testLocal4, []byte(peer.String()))
		if err := conn.Demux(carrier, off); err != nil {
			t.Fatal(err)
		}
	}
	var buf [64]byte
	for _, peer := range peers {
		n, from, err := conn.ReadFrom(buf[:])
		if err != nil || from != peer || string(buf[:n]) != peer.String() {
			t.Fatalf("ReadFrom=(%q,%v,%v), want (%q,%v,nil)", buf[:n], from, err, peer.String(), peer)
		}
		// Reply to sender.
		if _, err = conn.WriteTo(buf[:n], from); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write([]byte("x")); err != lneto.ErrZeroDestination {
		t.Fatalf("Write on unconnected conn err=%v, want %v", err, lneto.ErrZeroDestination)
	}
	for _, peer := range peers {
		carrier, off := makeIPCarrier(peer.Addr(), 64)
		n, err := conn.Encapsulate(carrier, 0, off)
		if err != nil || n == 0 {
			t.Fatal("Encapsulate:", n, err)
		}
		ufrm, _ := NewFrame(carrier[off : off+n])
		_, dstIP, _, _, _ := internal.GetIPAddr(carrier)
		if ufrm.DestinationPort() != peer.Port() || !internal.BytesEqual(dstIP, peer.Addr().AsSlice()) {
			t.Fatalf("reply sent to %v:%d, want %v", dstIP, ufrm.DestinationPort(), peer)
		}
	}
}

func TestConn_Connected(t *testing.T) {
	conn := newTestConn(t)
	if got := conn.RemoteAddrPort(); got != testRemote4 {
		t.Fatalf("RemoteAddrPort()=%v, want %v", got, testRemote4)
	}
	other := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 9)
	if _, err := conn.WriteTo([]byte("x"), other); err != lneto.ErrMismatch {
		t.Fatalf("WriteTo other on connected conn err=%v, want %v", err, lneto.ErrMismatch)
	}
	if _, err := conn.WriteTo([]byte("x"), testRemote4); err != nil {
		t.Fatalf("WriteTo remote on connected conn err=%v", err)
	}
	carrier, off := makeIPUDP(testRemote4, testLocal4, []byte("hi"))
	if err := conn.Demux(carrier, off); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	n, from, err := conn.ReadFrom(buf[:])
	if err != nil || from != testRemote4 || string(buf[:n]) != "hi" {
		t.Fatalf("ReadFrom=(%q,%v,%v)", buf[:n], from, err)
	}
}

// TestConn_Deadlines checks blocking calls return os.ErrDeadlineExceeded once a deadline passes.
func TestConn_Deadlines(t *testing.T) {
	tests := []struct {
		name string
		set  func(c *Conn, t time.Time) error
		op   func(c *Conn) error
	}{
		{
			name: "read",
			set:  (*Conn).SetReadDeadline,
			op:   func(c *Conn) error { _, err := c.Read(make([]byte, 8)); return err },
		},
		{
			name: "readfrom-deadline",
			set:  (*Conn).SetDeadline,
			op:   func(c *Conn) error { _, _, err := c.ReadFrom(make([]byte, 8)); return err },
		},
		{
			name: "write-full-queue",
			set:  (*Conn).SetWriteDeadline,
			op: func(c *Conn) error {
				for {
					if _, err := c.Write([]byte{1}); err != nil {
						return err
					}
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConn(t)
			if err := tc.set(conn, time.Now().Add(10*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(conn); err != os.ErrDeadlineExceeded {
				t.Fatalf("err=%v, want %v", err, os.ErrDeadlineExceeded)
			}
		})
	}
}

func TestConn_CloseSemantics(t *testing.T) {
	conn := newTestConn(t)
	if err := conn.Demux(makeUDPFrame(testRemote4.Port(), testLocal4.Port(), []byte("last")), 0); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != net.ErrClosed {
		t.Fatalf("second Close err=%v, want %v", err, net.ErrClosed)
	}
	if conn.IsOpen() || !conn.IsRecyclable() {
		t.Fatalf("closed idle conn: IsOpen=%v IsRecyclable=%v", conn.IsOpen(), conn.IsRecyclable())
	}
	if _, err := conn.Write([]byte("x")); err != net.ErrClosed {
		t.Fatalf("Write after Close err=%v, want %v", err, net.ErrClosed)
	}
	if err := conn.SetDeadline(time.Now()); err != net.ErrClosed {
		t.Fatalf("SetDeadline after Close err=%v, want %v", err, net.ErrClosed)
	}
	var buf [8]byte
	n, err := conn.Read(buf[:])
	if err != nil || string(buf[:n]) != "last" {
		t.Fatalf("Read after Close=(%q,%v), want buffered datagram", buf[:n], err)
	}
	if _, err = conn.Read(buf[:]); err != net.ErrClosed {
		t.Fatalf("Read drained closed conn err=%v, want %v", err, net.ErrClosed)
	}
}

// TestConn_HandleInvalidation checks handles of a connection fail with net.ErrClosed once it is aborted or reopened.
func TestConn_HandleInvalidation(t *testing.T) {
	tests := []struct {
		name      string
		end       func(c *Conn) error
		wantValid bool
	}{
		{name: "none", end: func(c *Conn) error { return nil }, wantValid: true},
		{name: "close", end: (*Conn).Close, wantValid: true},
		{name: "abort", end: func(c *Conn) error { c.Abort(); return nil }},
		{name: "close-reopen", end: func(c *Conn) error {
			c.Close()
			return c.Open(testLocal4, testRemote4)
		}},
		{name: "configure", end: func(c *Conn) error {
			return c.Configure(Config{RxBuf: make([]byte, 64), TxBuf: make([]byte, 64), RxQueueSize: 1, TxQueueSize: 1, RWBackoff: backoffYield, MTU: ethernet.MaxMTU})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConn(t)
			const userData = "ud"
			h := conn.HandleWith(userData)
			if h.UserData() != userData || h.Conn() != conn || !h.IsValid() {
				t.Fatal("fresh handle: bad UserData, Conn or IsValid")
			}
			if err := tc.end(conn); err != nil {
				t.Fatal(err)
			}
			// Reopened conn may hold data of the new connection: stale handle must not see it.
			conn.Demux(makeUDPFrame(testRemote4.Port(), testLocal4.Port(), []byte("new")), 0)
			if h.IsValid() != tc.wantValid {
				t.Fatalf("IsValid()=%v, want %v", h.IsValid(), tc.wantValid)
			}
			if tc.wantValid {
				if h.LocalAddr() != testLocal4 || h.RemoteAddrPort() != testRemote4 {
					t.Fatalf("valid handle addrs %v %v", h.LocalAddr(), h.RemoteAddrPort())
				}
				return
			}
			if h.LocalAddr().IsValid() || h.RemoteAddrPort().IsValid() {
				t.Fatalf("stale handle addrs %v %v, want zero", h.LocalAddr(), h.RemoteAddrPort())
			}
			var buf [8]byte
			_, err1 := h.Read(buf[:])
			_, _, err2 := h.ReadFrom(buf[:])
			_, err3 := h.Write([]byte("x"))
			_, err4 := h.WriteTo([]byte("x"), testRemote4)
			err5 := h.SetDeadline(time.Time{})
			err6 := h.SetReadDeadline(time.Time{})
			err7 := h.SetWriteDeadline(time.Time{})
			err8 := h.Close()
			for i, err := range []error{err1, err2, err3, err4, err5, err6, err7, err8} {
				if err != net.ErrClosed {
					t.Errorf("stale handle op %d err=%v, want %v", i+1, err, net.ErrClosed)
				}
			}
			if tc.name == "close-reopen" && (!conn.IsOpen() || conn.BufferedInput() == 0) {
				t.Fatal("stale handle Close affected reopened conn")
			}
		})
	}
}

func TestConn_HandleClose(t *testing.T) {
	conn := newTestConn(t)
	h := conn.HandleWith(nil)
	if _, err := h.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if conn.IsRecyclable() {
		t.Fatal("conn recyclable with unsent datagram")
	}
	var buf [64]byte
	if n, err := conn.Encapsulate(buf[:], -1, 0); err != nil || n != sizeHeader+3 {
		t.Fatalf("Encapsulate after Close=(%d,%v)", n, err)
	}
	if !conn.IsRecyclable() {
		t.Fatal("closed drained conn not recyclable")
	}
}

// TestConn_MTUBounds checks Write limits payloads by MTU and the IP family of the remote address.
func TestConn_MTUBounds(t *testing.T) {
	tests := []struct {
		name       string
		mtu        uint16
		raddr      netip.AddrPort
		maxPayload int
	}{
		{name: "ipv6-min-payload", mtu: 49, raddr: testRemote6, maxPayload: 1},
		{name: "ethernet-min-ipv4", mtu: ethernet.MinimumMTU, raddr: testRemote4, maxPayload: ethernet.MinimumMTU - 28},
		{name: "ethernet-min-ipv6", mtu: ethernet.MinimumMTU, raddr: testRemote6, maxPayload: ethernet.MinimumMTU - 48},
		{name: "max-ipv4", mtu: 65535, raddr: testRemote4, maxPayload: 65535 - 28},
		{name: "max-ipv6", mtu: 65535, raddr: testRemote6, maxPayload: 65535 - 48},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newTestConnBuf(t, tc.mtu, 1<<16) // Larger than any payload so only the MTU limits Write.
			if err := conn.Open(testLocal4, tc.raddr); err != nil {
				t.Fatal(err)
			}
			_, err := conn.Write(make([]byte, tc.maxPayload+1))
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

// TestConn_MTUReopenFamily checks the payload limit follows the IP family of a reopened conn's remote.
func TestConn_MTUReopenFamily(t *testing.T) {
	const mtu = ethernet.MaxMTU
	conn := newTestConnBuf(t, mtu, 2048)
	payload := make([]byte, mtu-28) // Fits IPv4, exceeds IPv6 by 20 bytes.
	if err := conn.Open(testLocal4, testRemote4); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal("IPv4 write:", err)
	}
	conn.Abort()
	if err := conn.Open(testLocal6, testRemote6); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload); err != lneto.ErrShortBuffer {
		t.Fatalf("IPv6 write got err=%v, want %v", err, lneto.ErrShortBuffer)
	}
	if _, err := conn.Write(payload[:mtu-48]); err != nil {
		t.Fatal("IPv6 write:", err)
	}
}
