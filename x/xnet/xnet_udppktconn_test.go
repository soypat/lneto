package xnet

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/udp"
)

const (
	testUDPBufSize   = 2048
	testUDPQueueSize = 4
)

// newUDPTestPair creates a server/client StackAsync pair for UDP tests with
// static addresses and each stack's gateway pointing at the peer.
func newUDPTestPair(t testing.TB, seed int64) (s1, s2 *StackAsync) {
	t.Helper()
	s1, s2 = new(StackAsync), new(StackAsync)
	if err := s1.Reset(StackConfig{
		Hostname:          "UDP-1",
		RandSeed:          seed,
		StaticAddress4:    [4]byte{10, 1, 0, 1},
		HardwareAddress:   [6]byte{0xaa, 0xbb, 0, 0, 0, 1},
		MTU:               ethernet.MaxMTU,
		MaxActiveUDPPorts: 4,
	}); err != nil {
		t.Fatal("sv Reset:", err)
	}
	if err := s2.Reset(StackConfig{
		Hostname:          "UDP-2",
		RandSeed:          ^seed,
		StaticAddress4:    [4]byte{10, 1, 0, 2},
		HardwareAddress:   [6]byte{0xaa, 0xbb, 0, 0, 0, 2},
		MTU:               ethernet.MaxMTU,
		MaxActiveUDPPorts: 4,
	}); err != nil {
		t.Fatal("cl Reset:", err)
	}
	s1.SetGatewayHardwareAddr(s2.HardwareAddr())
	s2.SetGatewayHardwareAddr(s1.HardwareAddr())
	return s1, s2
}

// TestStackAsyncRegisterListenerUDP_ReceiveData registers an unconnected udp.Conn as
// a listener and verifies that a datagram from a dialed client is delivered
// with the correct payload and sender address.
func TestStackAsyncRegisterListenerUDP_ReceiveData(t *testing.T) {
	const (
		svPort = 9000
		clPort = 9001
	)
	sv, cl := newUDPTestPair(t, 1234)
	buf := make([]byte, ethernet.MaxMTU+ethernet.MaxOverheadSize)

	var pc udp.Conn
	if err := pc.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("pc Configure:", err)
	}
	if err := pc.Open(netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort), netip.AddrPort{}); err != nil {
		t.Fatal("pc.Open:", err)
	}
	if err := sv.RegisterListenerUDP(&pc); err != nil {
		t.Fatal("RegisterListenerUDP:", err)
	}

	var conn udp.Conn
	if err := conn.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("conn Configure:", err)
	}
	if err := cl.DialUDP4(&conn, clPort, sv.Addr4(), svPort); err != nil {
		t.Fatal("DialUDP4:", err)
	}

	want := []byte("hello listener")
	if _, err := conn.Write(want); err != nil {
		t.Fatal("Write:", err)
	}
	if exchangeEthernetOnce(t, cl, sv, buf) == 0 {
		t.Fatal("no packet sent by client")
	}

	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var rbuf [testUDPBufSize]byte
	n, senderAddr, err := pc.ReadFrom(rbuf[:])
	if err != nil {
		t.Fatal("ReadFrom:", err)
	}
	if !bytes.Equal(rbuf[:n], want) {
		t.Errorf("data: got %q, want %q", rbuf[:n], want)
	}
	wantSender := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), clPort)
	if senderAddr != wantSender {
		t.Errorf("sender addr: got %v, want %v", senderAddr, wantSender)
	}
}

// TestStackAsyncRegisterListenerUDP_ReplyToClient registers a PacketConn, receives
// a datagram, then calls WriteTo to send a reply back to the sender and verifies
// the client's udp.Conn reads it.
func TestStackAsyncRegisterListenerUDP_ReplyToClient(t *testing.T) {
	const (
		svPort = 9002
		clPort = 9003
	)
	sv, cl := newUDPTestPair(t, 5678)
	buf := make([]byte, ethernet.MaxMTU+ethernet.MaxOverheadSize)

	var pc udp.Conn
	if err := pc.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("pc Configure:", err)
	}
	if err := pc.Open(netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort), netip.AddrPort{}); err != nil {
		t.Fatal("pc.Open:", err)
	}
	if err := sv.RegisterListenerUDP(&pc); err != nil {
		t.Fatal("RegisterListenerUDP:", err)
	}

	var conn udp.Conn
	if err := conn.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("conn Configure:", err)
	}
	if err := cl.DialUDP4(&conn, clPort, sv.Addr4(), svPort); err != nil {
		t.Fatal("DialUDP4:", err)
	}

	// Client → Server
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal("Write:", err)
	}
	exchangeEthernetOnce(t, cl, sv, buf)

	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var rbuf [testUDPBufSize]byte
	_, senderAddr, err := pc.ReadFrom(rbuf[:])
	if err != nil {
		t.Fatal("ReadFrom:", err)
	}

	// Server → Client
	reply := []byte("pong")
	pc.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := pc.WriteTo(reply, senderAddr); err != nil {
		t.Fatal("WriteTo:", err)
	}
	if exchangeEthernetOnce(t, sv, cl, buf) == 0 {
		t.Fatal("no reply packet from server")
	}

	var rbuf2 [testUDPBufSize]byte
	n, err := conn.Read(rbuf2[:])
	if err != nil {
		t.Fatal("conn.Read:", err)
	}
	if !bytes.Equal(rbuf2[:n], reply) {
		t.Errorf("reply data: got %q, want %q", rbuf2[:n], reply)
	}
}

// TestStackAsyncRegisterListenerUDP_MultiSource verifies that a single PacketConn
// registered via RegisterListenerUDP (no MAC filter) receives datagrams from two
// distinct clients and ReadFrom returns the correct sender address for each.
func TestStackAsyncRegisterListenerUDP_MultiSource(t *testing.T) {
	const (
		svPort = 9004
		clPort = 9005
	)
	buf := make([]byte, ethernet.MaxMTU+ethernet.MaxOverheadSize)

	sv := new(StackAsync)
	if err := sv.Reset(StackConfig{
		Hostname:          "UDPSvMS",
		RandSeed:          999,
		StaticAddress4:    [4]byte{10, 1, 0, 1},
		HardwareAddress:   [6]byte{0xaa, 0xbb, 0, 0, 0, 1},
		MTU:               ethernet.MaxMTU,
		MaxActiveUDPPorts: 1,
	}); err != nil {
		t.Fatal("sv Reset:", err)
	}

	cl1 := new(StackAsync)
	cl1Addr := [4]byte{10, 1, 0, 2}
	if err := cl1.Reset(StackConfig{
		Hostname:          "UDPCl1",
		RandSeed:          111,
		StaticAddress4:    cl1Addr,
		HardwareAddress:   [6]byte{0xaa, 0xbb, 0, 0, 0, 2},
		MTU:               ethernet.MaxMTU,
		MaxActiveUDPPorts: 1,
	}); err != nil {
		t.Fatal("cl1 Reset:", err)
	}

	cl2 := new(StackAsync)
	cl2Addr := [4]byte{10, 1, 0, 3}
	if err := cl2.Reset(StackConfig{
		Hostname:          "UDPCl2",
		RandSeed:          222,
		StaticAddress4:    cl2Addr,
		HardwareAddress:   [6]byte{0xaa, 0xbb, 0, 0, 0, 3},
		MTU:               ethernet.MaxMTU,
		MaxActiveUDPPorts: 1,
	}); err != nil {
		t.Fatal("cl2 Reset:", err)
	}

	cl1.SetGatewayHardwareAddr(sv.HardwareAddr())
	cl2.SetGatewayHardwareAddr(sv.HardwareAddr())

	var pc udp.Conn
	if err := pc.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("pc Configure:", err)
	}
	if err := pc.Open(netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort), netip.AddrPort{}); err != nil {
		t.Fatal("pc.Open:", err)
	}
	if err := sv.RegisterListenerUDP(&pc); err != nil {
		t.Fatal("RegisterListenerUDP:", err)
	}

	// Client 1 dials and sends.
	var conn1 udp.Conn
	if err := conn1.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("conn1 Configure:", err)
	}
	if err := cl1.DialUDP4(&conn1, clPort, sv.Addr4(), svPort); err != nil {
		t.Fatal("cl1 DialUDP4:", err)
	}
	msg1 := []byte("from-client-1")
	if _, err := conn1.Write(msg1); err != nil {
		t.Fatal("conn1 Write:", err)
	}
	exchangeEthernetOnce(t, cl1, sv, buf)

	// Client 2 dials and sends.
	var conn2 udp.Conn
	if err := conn2.Configure(udp.Config{
		RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
		RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
		RWBackoff: backoffYield,
		MTU:       uint16(sv.MTU()),
	}); err != nil {
		t.Fatal("conn2 Configure:", err)
	}
	if err := cl2.DialUDP4(&conn2, clPort, sv.Addr4(), svPort); err != nil {
		t.Fatal("cl2 DialUDP4:", err)
	}
	msg2 := []byte("from-client-2")
	if _, err := conn2.Write(msg2); err != nil {
		t.Fatal("conn2 Write:", err)
	}
	exchangeEthernetOnce(t, cl2, sv, buf)

	// Server reads both datagrams.
	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	type recv struct {
		data []byte
		from netip.AddrPort
	}
	var got [2]recv
	var rbuf [testUDPBufSize]byte
	for i := range 2 {
		n, addr, err := pc.ReadFrom(rbuf[:])
		if err != nil {
			t.Fatalf("ReadFrom[%d]: %v", i, err)
		}
		got[i] = recv{data: bytes.Clone(rbuf[:n]), from: addr}
	}

	wantFrom1 := netip.AddrPortFrom(netip.AddrFrom4(cl1Addr), clPort)
	wantFrom2 := netip.AddrPortFrom(netip.AddrFrom4(cl2Addr), clPort)

	// Datagrams may arrive in either order.
	if got[0].from == wantFrom1 {
		if !bytes.Equal(got[0].data, msg1) {
			t.Errorf("[0] data: got %q, want %q", got[0].data, msg1)
		}
		if got[1].from != wantFrom2 || !bytes.Equal(got[1].data, msg2) {
			t.Errorf("[1]: got addr=%v data=%q, want addr=%v data=%q", got[1].from, got[1].data, wantFrom2, msg2)
		}
	} else {
		if got[0].from != wantFrom2 || !bytes.Equal(got[0].data, msg2) {
			t.Errorf("[0]: got addr=%v data=%q, want addr=%v data=%q", got[0].from, got[0].data, wantFrom2, msg2)
		}
		if got[1].from != wantFrom1 || !bytes.Equal(got[1].data, msg1) {
			t.Errorf("[1]: got addr=%v data=%q, want addr=%v data=%q", got[1].from, got[1].data, wantFrom1, msg1)
		}
	}
}

// M3: the address returned by ReadFrom must not change when a later datagram arrives
// from another sender, else replies to the first sender go to the second.
func TestStackGoUDPReadFromAddrNotAliased(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const udpPorts = 1
	const seedRng = 0x1337_c0de
	const svPort, clPort = 9000, 9001
	sv := newTestStack(t, "s1", seedRng, mtu, 0, udpPorts)
	cl1 := newTestStack(t, "s2", ^seedRng, mtu, 0, udpPorts)
	cl2 := newTestStack(t, "s3", seedRng+1, mtu, 0, udpPorts)
	if cl1.Addr4() == cl2.Addr4() || cl1.Addr4() == sv.Addr4() || cl2.Addr4() == sv.Addr4() {
		t.Fatal("test stacks must have distinct addresses")
	}

	sg := newTestStackGo(sv, 1, time.Second, 1)
	svaddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), svPort)
	sock, err := sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, svaddr, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	pc := sock.(net.PacketConn)
	defer pc.Close()

	var buf [ethernet.MaxMTU + ethernet.MaxOverheadSize]byte
	var rbuf [64]byte
	var froms []net.Addr
	for _, cl := range []*StackAsync{cl1, cl2} {
		cl.SetGatewayHardwareAddr(sv.HardwareAddr())
		var conn udp.Conn
		err := conn.Configure(udp.Config{
			RxBuf: make([]byte, testUDPBufSize), TxBuf: make([]byte, testUDPBufSize),
			RxQueueSize: testUDPQueueSize, TxQueueSize: testUDPQueueSize,
			RWBackoff: backoffYield,
			MTU:       uint16(sv.MTU()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.DialUDP(&conn, clPort, svaddr); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if exchangeEthernetOnce(t, cl, sv, buf[:]) == 0 {
			t.Fatal("no datagram from client")
		}
		pc.SetReadDeadline(time.Now().Add(time.Second))
		_, from, err := pc.ReadFrom(rbuf[:])
		if err != nil {
			t.Fatal(err)
		}
		froms = append(froms, from)
	}
	want := []string{
		netip.AddrPortFrom(netip.AddrFrom4(cl1.Addr4()), clPort).String(),
		netip.AddrPortFrom(netip.AddrFrom4(cl2.Addr4()), clPort).String(),
	}
	for i, from := range froms {
		if from.String() != want[i] {
			t.Errorf("ReadFrom #%d address is now %s, want %s", i, from, want[i])
		}
	}
}

// UDP sockets from StackGo are sized by the UDP pool (zero→MTU), never by the TCP pool config.
func TestStackGoUDPBufferSizes(t *testing.T) {
	const tcpBufSize = 64 * 1024
	tests := []struct {
		name           string
		cfg            UDPPoolConfig
		wantTx, wantRx int // zero means stack MTU.
	}{
		{name: "default", cfg: UDPPoolConfig{}},
		{name: "explicit", cfg: UDPPoolConfig{TxBufSize: 512, RxBufSize: 256, QueueSize: 2}, wantTx: 512, wantRx: 256},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sv, cl := newUDPTestPair(t, int64(i)+1)
			if tc.wantTx == 0 {
				tc.wantTx = sv.MTU()
			}
			if tc.wantRx == 0 {
				tc.wantRx = sv.MTU()
			}
			tc.cfg.PoolSize = 2
			sg := sv.StackBlocking(backoffYield).StackGo(StackGoConfig{
				TCPPool: newTestTCPPool(t, sv, TCPPoolConfig{TxBufSize: tcpBufSize, RxBufSize: tcpBufSize}),
				UDPPool: newTestUDPPool(t, sv, tc.cfg),
			})
			raddr := netip.AddrPortFrom(netip.AddrFrom4(cl.Addr4()), 9100)

			// Dial path: connected udp.Conn.
			sock, err := sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, netip.AddrPort{}, raddr)
			if err != nil {
				t.Fatal(err)
			}
			conn := sock.(interface{ LnetoConn() udp.ConnHandle }).LnetoConn().Conn()
			defer conn.Close()
			if got := conn.SizeOutput(); got != tc.wantTx {
				t.Errorf("dial tx size: got %d, want %d", got, tc.wantTx)
			}
			if got := conn.SizeInput(); got != tc.wantRx {
				t.Errorf("dial rx size: got %d, want %d", got, tc.wantRx)
			}

			// Listen path: unconnected udp.Conn. Expired deadline: write fits now or fails without retry.
			laddr := netip.AddrPortFrom(netip.AddrFrom4(sv.Addr4()), 9101)
			sock, err = sg.SocketNetip(context.Background(), "udp", syscall.AF_INET, sockDGRAM, laddr, netip.AddrPort{})
			if err != nil {
				t.Fatal(err)
			}
			pc := sock.(net.PacketConn)
			defer pc.Close()
			pc.SetWriteDeadline(time.Now().Add(-time.Second))
			to := net.UDPAddrFromAddrPort(raddr)
			maxWrite := min(tc.wantTx, sv.MTU()-28)
			if _, err := pc.WriteTo(make([]byte, maxWrite+1), to); !errors.Is(err, lneto.ErrShortBuffer) {
				t.Errorf("listen write %d bytes: got err %v, want %v", maxWrite+1, err, lneto.ErrShortBuffer)
			}
			if _, err := pc.WriteTo(make([]byte, maxWrite), to); err != nil {
				t.Errorf("listen write %d bytes: %v", maxWrite, err)
			}
		})
	}
}
