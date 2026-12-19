package tcp

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
)

// lrSeg builds a TCP frame from srcPort to port 80 with payload and no options.
func lrSeg(t *testing.T, srcPort uint16, seg Segment, payload []byte) []byte {
	t.Helper()
	pkt := make([]byte, sizeHeaderTCP+len(payload))
	f, err := NewFrame(pkt)
	if err != nil {
		t.Fatal(err)
	}
	seg.DATALEN = Size(len(payload))
	f.SetSourcePort(srcPort)
	f.SetDestinationPort(80)
	f.SetSegment(seg, 5)
	copy(pkt[sizeHeaderTCP:], payload)
	return pkt
}

// lrSend returns the segment h emits next, if any.
func lrSend(t *testing.T, h *Handler) Segment {
	t.Helper()
	var buf [1500]byte
	n, err := h.Send(buf[:])
	if err != nil {
		t.Fatal("send:", err)
	} else if n == 0 {
		return Segment{}
	}
	f, _ := NewFrame(buf[:n])
	return f.Segment(len(f.Payload()))
}

// lrListenRST takes a fresh listener through SYN-RECEIVED with peer port 1001 (IRS 5000),
// stages oooLen out-of-order bytes, then resets it back to LISTEN.
func lrListenRST(t *testing.T, server *Handler, oooLen int) {
	t.Helper()
	if err := server.Recv(lrSeg(t, 1001, Segment{SEQ: 5000, WND: 1000, Flags: FlagSYN}, nil)); err != nil {
		t.Fatal("SYN:", err)
	}
	lrSend(t, server) // SYN|ACK.
	server.RequeueControl()
	if oooLen > 0 {
		server.Recv(lrSeg(t, 1001, Segment{SEQ: 5002, WND: 1000, Flags: FlagPSH}, bytes.Repeat([]byte{'A'}, oooLen)))
	}
	server.Recv(lrSeg(t, 1001, Segment{SEQ: 105_000, WND: 1000, Flags: FlagACK}, []byte{1})) // Out of window: challenge ACK.
	if err := server.Recv(lrSeg(t, 1001, Segment{SEQ: 5001, Flags: FlagRST}, nil)); !IsDroppedErr(err) {
		t.Fatal("RST:", err)
	}
	if server.State() != StateListen {
		t.Fatal("want LISTEN after RST, got", server.State())
	}
}

// TestListenRST_MatchesFreshListen verifies a RST in SYN-RECEIVED leaves no state of the
// peer behind: the listener must look like a fresh one. Add new peer-derived fields here.
func TestListenRST_MatchesFreshListen(t *testing.T) {
	const iss = 1000
	snap := func(h *Handler) string {
		// Not compared: requeueControl and a pending challenge ACK survive, but the next
		// SYN overwrites the first and its successful Recv clears the second.
		s := &h.scb
		return fmt.Sprint(h.remotePort, h.wndShiftPeer, h.peerOfferedWS, h.reasm.held, h.closing,
			h.shutdownRx, h.nRetransmit, h.synUnsent, h.recvWindow(),
			h.bufRx.Buffered(), h.bufTx.BufferedUnsent(), h.bufTx.BufferedSent(),
			s._state, s.snd.MSS, s.rcv.WND, s.pending, s.dupack, s.nRetransmit)
	}
	server := newHandler(t, 512, 4)
	if err := server.OpenListen(80, iss); err != nil {
		t.Fatal(err)
	}
	lrListenRST(t, server, 300)
	fresh := newHandler(t, 512, 4)
	if err := fresh.OpenListen(80, iss+server.scb.rstJump()); err != nil {
		t.Fatal(err)
	}
	if got, want := snap(server), snap(fresh); got != want {
		t.Errorf("listener after RST differs from fresh listener:\n got  %s\n want %s", got, want)
	}
}

// TestListenRST_SimultaneousOpenRefused verifies a RST in SYN-RECEIVED reached by an active
// open (simultaneous open) refuses the connection instead of listening (RFC 9293 §3.10.7.4).
func TestListenRST_SimultaneousOpenRefused(t *testing.T) {
	client := newHandler(t, 512, 4)
	if err := client.OpenActive(1000, 80, 100); err != nil {
		t.Fatal(err)
	}
	lrSend(t, client) // SYN.
	in := func(srcPort uint16, seg Segment) error {
		pkt := lrSeg(t, srcPort, seg, nil)
		f, _ := NewFrame(pkt)
		f.SetDestinationPort(1000)
		return client.Recv(pkt)
	}
	if err := in(80, Segment{SEQ: 5000, WND: 512, Flags: FlagSYN}); err != nil || client.State() != StateSynRcvd {
		t.Fatal("simultaneous SYN:", err, client.State())
	}
	if err := in(80, Segment{SEQ: 5001, Flags: FlagRST}); err == nil || client.State() != StateClosed {
		t.Fatalf("want refused (CLOSED) after RST, got %s err=%v", client.State(), err)
	}
	in(4444, Segment{SEQ: 9000, WND: 512, Flags: FlagSYN})
	if client.State() != StateClosed {
		t.Fatal("active open accepted a SYN from an unrelated port:", client.State())
	}
}

// TestListenRST_StaleReassembly verifies out-of-order bytes from a reset peer never reach the
// next peer: neither its window nor its stream.
func TestListenRST_StaleReassembly(t *testing.T) {
	server := newHandler(t, 512, 4)
	server.OpenListen(80, 1000)
	lrListenRST(t, server, 10) // Would hold seq 5002..5011.
	b := newHandler(t, 512, 4)
	b.OpenActive(2002, 80, 4996) // B's 5 bytes end at 5002.
	var buf [1500]byte
	establish(t, b, server, buf[:])
	if w := server.recvWindow(); w != Size(server.bufRx.Size()) {
		t.Errorf("window to new peer %d, want %d", w, server.bufRx.Size())
	}
	err := server.Recv(lrSeg(t, 2002, Segment{SEQ: 4997, ACK: server.scb.snd.NXT, WND: 512, Flags: pshack}, []byte("bbbbb")))
	if err != nil {
		t.Fatal(err)
	}
	var rd [64]byte
	if n, _ := server.Read(rd[:]); string(rd[:n]) != "bbbbb" {
		t.Errorf("new peer's stream = %q, want %q", rd[:n], "bbbbb")
	}
}

// TestConn_ListenCloseRacesRST verifies a Close made in SYN-RECEIVED still takes effect when a
// RST returns the connection to LISTEN before the FIN was sent: no other peer is accepted.
func TestConn_ListenCloseRacesRST(t *testing.T) {
	conn := newConfiguredConn(t)
	conn.OpenListen(80, 100)
	lrConnRecv(t, conn, 2, 1000, Segment{SEQ: 500, WND: 512, Flags: FlagSYN})
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	lrConnRecv(t, conn, 2, 1000, Segment{SEQ: 501, Flags: FlagRST})
	lrConnRecv(t, conn, 3, 1001, Segment{SEQ: 900, WND: 512, Flags: FlagSYN})
	if st := conn.State(); st != StateClosed {
		t.Fatal("closed listener did not reach CLOSED:", st)
	}
}

// TestConn_SimultaneousOpenRefusedErr verifies a refused simultaneous open reports
// [lneto.ErrConnRefused], like a RST in SYN-SENT does.
func TestConn_SimultaneousOpenRefusedErr(t *testing.T) {
	conn := newConfiguredConn(t)
	if err := conn.OpenActive(80, netip.MustParseAddrPort("10.0.0.2:1000"), 100); err != nil {
		t.Fatal(err)
	}
	lrSend(t, &conn.h) // SYN.
	if err := lrConnRecv(t, conn, 2, 1000, Segment{SEQ: 500, WND: 512, Flags: FlagSYN}); err != nil || conn.State() != StateSynRcvd {
		t.Fatal("simultaneous SYN:", err, conn.State())
	}
	lrConnRecv(t, conn, 2, 1000, Segment{SEQ: 501, Flags: FlagRST})
	if conn.State() != StateClosed {
		t.Fatal("want CLOSED after RST, got", conn.State())
	}
	if err := conn.Err(); err != lneto.ErrConnRefused {
		t.Errorf("Err() = %v, want %v", err, lneto.ErrConnRefused)
	}
}

// lrConnRecv delivers a lone TCP header from host 10.0.0.<host> to conn.
func lrConnRecv(t *testing.T, conn *Conn, host byte, srcPort uint16, seg Segment) error {
	t.Helper()
	const ipLen = 20
	var buf [ipLen + sizeHeaderTCP]byte
	ifrm, err := ipv4.NewFrame(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	ifrm.SetVersionAndIHL(4, ipLen/4)
	ifrm.SetTotalLength(uint16(len(buf)))
	ifrm.SetProtocol(lneto.IPProtoTCP)
	*ifrm.SourceAddr() = [4]byte{10, 0, 0, host}
	*ifrm.DestinationAddr() = [4]byte{10, 0, 0, 1}
	copy(buf[ipLen:], lrSeg(t, srcPort, seg, nil))
	return conn.Demux(buf[:], ipLen)
}
