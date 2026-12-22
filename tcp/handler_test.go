package tcp

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"testing"

	"github.com/soypat/lneto/ethernet"
)

func TestHandler_DupACKRetransmitAfterClose(t *testing.T) {
	client, server := newHandler(t, 1024, 3), newHandler(t, 1024, 3)
	setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
	buf := make([]byte, 1024)
	establish(t, client, server, buf)
	data := []byte("lost before FIN")
	if n, err := client.Write(data); err != nil || n != len(data) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	n, err := client.Send(buf)
	if err != nil || n != sizeHeaderTCP+len(data) {
		t.Fatalf("initial Send = %d, %v", n, err)
	}
	initial := mustSegment(t, buf[:n], len(data))
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	n, err = client.Send(buf)
	if err != nil || n != sizeHeaderTCP {
		t.Fatalf("FIN Send = %d, %v", n, err)
	}
	if fin := mustSegment(t, buf[:n], 0); !fin.Flags.HasAny(FlagFIN) || client.State() != StateFinWait1 {
		t.Fatalf("FIN = %v, state = %v", fin, client.State())
	}
	next := client.scb.SendNext()
	ack, err := NewFrame(buf[:sizeHeaderTCP])
	if err != nil {
		t.Fatal(err)
	}
	ack.ClearHeader()
	ack.SetSourcePort(server.LocalPort())
	ack.SetDestinationPort(client.LocalPort())
	ack.SetSegment(server.scb.MakeChallengeACK(), 5)
	for i := range retransmitAfterDupacks {
		if err := client.Recv(buf[:sizeHeaderTCP]); err != nil {
			t.Fatalf("duplicate ACK %d: %v", i+1, err)
		}
		if i+1 < retransmitAfterDupacks && client.scb.HasPendingRetransmit() {
			t.Fatalf("retransmit pending after only %d duplicate ACKs", i+1)
		}
	}
	n, err = client.Send(buf)
	if err != nil || n != sizeHeaderTCP+len(data) {
		t.Fatalf("Send after duplicate ACKs = %d, %v; want %d bytes", n, err, sizeHeaderTCP+len(data))
	}
	resent := mustSegment(t, buf[:n], len(data))
	if resent.SEQ != initial.SEQ || resent.Flags != initial.Flags || !bytes.Equal(buf[sizeHeaderTCP:n], data) {
		t.Fatalf("retransmission = %v, payload = %q", resent, buf[sizeHeaderTCP:n])
	}
	if client.scb.SendNext() != next || client.State() != StateFinWait1 {
		t.Fatalf("retransmission changed NXT or state: NXT=%d, state=%v", client.scb.SendNext(), client.State())
	}
	if err := server.Recv(buf[:n]); err != nil {
		t.Fatal(err)
	}
	n, err = server.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], data) {
		t.Fatalf("Read = %q, %v; want %q", buf[:n], err, data)
	}
}

func TestHandler_DupACKWithOutstandingFIN(t *testing.T) {
	for _, test := range []struct {
		name    string
		data    bool
		ackData bool
	}{
		{name: "FIN-only"},
		{name: "one-byte-outstanding", data: true},
		{name: "last-byte-acknowledged", data: true, ackData: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := newHandler(t, 1024, 3), newHandler(t, 1024, 3)
			setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
			buf := make([]byte, 1024)
			establish(t, client, server, buf)
			una := client.scb.snd.UNA
			if test.data {
				if n, err := client.Write([]byte("x")); n != 1 || err != nil {
					t.Fatalf("Write = %d, %v", n, err)
				}
				if n, err := client.Send(buf); n != sizeHeaderTCP+1 || err != nil {
					t.Fatalf("data Send = %d, %v", n, err)
				}
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			n, err := client.Send(buf)
			if n != sizeHeaderTCP || err != nil {
				t.Fatalf("FIN Send = %d, %v", n, err)
			}
			if fin := mustSegment(t, buf[:n], 0); !fin.Flags.HasAny(FlagFIN) || client.State() != StateFinWait1 {
				t.Fatalf("FIN = %v, state = %v", fin, client.State())
			}
			next := client.scb.SendNext()
			ack := server.scb.MakeChallengeACK()
			if test.ackData {
				ack.ACK = una + 1
			}
			frame, _ := NewFrame(buf[:sizeHeaderTCP])
			frame.ClearHeader()
			frame.SetSourcePort(server.LocalPort())
			frame.SetDestinationPort(client.LocalPort())
			frame.SetSegment(ack, 5)
			if test.ackData {
				if err := client.Recv(buf[:sizeHeaderTCP]); err != nil {
					t.Fatal(err)
				}
			}
			for range retransmitAfterDupacks {
				if err := client.Recv(buf[:sizeHeaderTCP]); err != nil {
					t.Fatal(err)
				}
			}
			wantData := test.data && !test.ackData
			if got := client.scb.HasPendingRetransmit(); got != wantData {
				t.Errorf("HasPendingRetransmit = %v, want %v", got, wantData)
			}
			n, err = client.Send(buf)
			if wantData {
				if err != nil || n != sizeHeaderTCP+1 {
					t.Fatalf("retransmit Send = %d, %v", n, err)
				}
				if seg := mustSegment(t, buf[:n], 1); seg.SEQ != una || buf[sizeHeaderTCP] != 'x' || client.scb.nRetransmit != 1 {
					t.Fatalf("retransmission = %v, payload = %q, count = %d", seg, buf[sizeHeaderTCP:n], client.scb.nRetransmit)
				}
			} else if n != 0 || err != nil || client.scb.nRetransmit != 0 {
				t.Errorf("FIN-only Send = %d, %v, retransmits = %d", n, err, client.scb.nRetransmit)
			}
			if client.scb.HasPending() {
				t.Error("retransmission left pending work")
			}
			if n, err := client.Send(buf); n != 0 || err != nil {
				t.Errorf("idle Send = %d, %v", n, err)
			}
			if client.scb.SendNext() != next || client.State() != StateFinWait1 {
				t.Fatalf("NXT=%d, state=%v; want NXT=%d, FIN-WAIT-1", client.scb.SendNext(), client.State(), next)
			}
		})
	}
}

// TestHandler_WriteAfterCloseRefused verifies Write fails once Close was
// called, including while the FIN is queued but not yet sent because a
// challenge ACK owed to the peer went out first.
func TestHandler_WriteAfterCloseRefused(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	setupClientServer(t, rand.New(rand.NewSource(3)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	// A segment far outside the window draws a challenge ACK (RFC 5961 §4).
	cb := client.ControlBlock()
	pkt := make([]byte, sizeHeaderTCP)
	frm, _ := NewFrame(pkt)
	frm.SetSourcePort(server.LocalPort())
	frm.SetDestinationPort(client.LocalPort())
	frm.SetSegment(Segment{SEQ: cb.RecvNext() + 1<<30, ACK: cb.SendNext(), WND: mtu, Flags: FlagACK}, 5)
	client.Recv(pkt)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Send(buf[:]); err != nil || n == 0 {
		t.Fatal("send:", n, err)
	} else if seg := mustSegment(t, buf[:n], 0); seg.Flags.HasAny(FlagFIN) {
		t.Fatalf("sent %v; the test needs the challenge ACK first, the FIN held", seg)
	}
	if n, err := client.Write([]byte("late")); err == nil || n != 0 {
		t.Fatalf("Write after Close = %d, %v in %s; want an error", n, err, client.State())
	}
}

// A second Close after the FIN was sent must be refused, not abort the connection.
// It succeeded, and the next Send called ControlBlock.Close in FIN-WAIT-1 and aborted.
func TestHandler_CloseTwice(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	setupClientServer(t, rand.New(rand.NewSource(3)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	if err := client.Close(); err != nil {
		t.Fatal(err)
	} else if _, err = client.Send(buf[:]); err != nil || client.State() != StateFinWait1 {
		t.Fatalf("FIN: %v, state %s", err, client.State())
	}
	if err := client.Close(); err == nil {
		t.Fatal("second Close accepted")
	}
	if _, err := client.Send(buf[:]); err != nil || client.State() != StateFinWait1 {
		t.Fatalf("Send after second Close: %v, state %s; want FIN-WAIT-1", err, client.State())
	}
}

// TestHandler_FINWithFullPacketQueue verifies the FIN goes out when the packet
// queue is full of unacknowledged data. It carries no data and needs no slot;
// held back, it also blocks the retransmission that would free one.
func TestHandler_FINWithFullPacketQueue(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const packets = 4
	client, server := newHandler(t, mtu, packets), newHandler(t, mtu, packets)
	setupClientServer(t, rand.New(rand.NewSource(3)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	for range packets {
		if _, err := client.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
		if n, err := client.Send(buf[:]); err != nil || n == 0 {
			t.Fatal("send:", n, err)
		}
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := client.Send(buf[:])
	if err != nil || n == 0 {
		t.Fatalf("Send after Close = %d, %v; want the FIN", n, err)
	} else if seg := mustSegment(t, buf[:n], 0); !seg.Flags.HasAny(FlagFIN) || client.State() != StateFinWait1 {
		t.Fatalf("sent %v in %s; want the FIN and FIN-WAIT-1", seg, client.State())
	}
}

func TestHandler(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(0))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])
	sendDataFull(t, client, server, []byte("hello"), rawbuf[:])
}

// SYN segments leave out options that do not fit the buffer, at least a header long.
// Returned 24 bytes sent in a buffer of 20, which panicked with a Policy set.
func TestHandler_SYNShortBuffer(t *testing.T) {
	for size := sizeHeaderTCP; size <= sizeHeaderTCP+8; size++ {
		client, server := newHandler(t, 1024, 3), newHandler(t, 1024, 3)
		setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
		buf := make([]byte, size)
		for _, from := range []*Handler{client, server} {
			n, err := from.Send(buf)
			if err != nil || n < sizeHeaderTCP || n > size {
				t.Fatalf("buffer of %d: Send = %d, %v", size, n, err)
			}
			to := client
			if from == client {
				to = server
			}
			if err = to.Recv(buf[:n]); err != nil {
				t.Fatalf("buffer of %d: %v", size, err)
			}
		}
		if client.State() != StateEstablished {
			t.Errorf("buffer of %d: client ended in %v", size, client.State())
		}
	}
}

func TestHandler_RequeueControlRetransmitsSYN(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(1))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)

	var rawbuf [mtu]byte
	n, err := client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending initial SYN:", err)
	} else if n < sizeHeaderTCP {
		t.Fatalf("initial SYN size=%d, want at least %d", n, sizeHeaderTCP)
	}
	initial := mustSegment(t, rawbuf[:n], 0)
	if initial.Flags != FlagSYN {
		t.Fatalf("initial flags=%s, want SYN", initial.Flags)
	}
	if client.State() != StateSynSent {
		t.Fatalf("client state=%s, want SYN-SENT", client.State())
	}

	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending before RequeueControl:", err)
	} else if n != 0 {
		t.Fatalf("Send before RequeueControl wrote %d bytes, want 0", n)
	}

	client.RequeueControl()
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client retransmitting SYN:", err)
	} else if n < sizeHeaderTCP {
		t.Fatalf("retransmitted SYN size=%d, want at least %d", n, sizeHeaderTCP)
	}
	retransmit := mustSegment(t, rawbuf[:n], 0)
	if retransmit.Flags != FlagSYN {
		t.Fatalf("retransmit flags=%s, want SYN", retransmit.Flags)
	}
	if retransmit.SEQ != initial.SEQ {
		t.Fatalf("retransmit SEQ=%d, want initial SEQ=%d", retransmit.SEQ, initial.SEQ)
	}

	if err := server.Recv(rawbuf[:n]); err != nil {
		t.Fatal("server receiving retransmitted SYN:", err)
	}
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending SYN-ACK:", err)
	}
	segSynAck := mustSegment(t, rawbuf[:n], 0)
	if segSynAck.Flags != synack {
		t.Fatalf("server flags=%s, want SYN-ACK", segSynAck.Flags)
	}
	if err := client.Recv(rawbuf[:n]); err != nil {
		t.Fatal("client receiving SYN-ACK:", err)
	}
	if client.State() != StateEstablished {
		t.Fatalf("client state=%s, want ESTABLISHED", client.State())
	}

	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:]) // final ACK.
	if err != nil {
		t.Fatal("client sending final ACK:", err)
	}
	if ack := mustSegment(t, rawbuf[:n], 0); ack.Flags != FlagACK {
		t.Fatalf("client final flags=%s, want ACK", ack.Flags)
	}
	if err := server.Recv(rawbuf[:n]); err != nil {
		t.Fatal("server receiving final ACK:", err)
	}

	client.RequeueControl()
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending after establishment:", err)
	} else if n != 0 {
		seg := mustSegment(t, rawbuf[:n], 0)
		t.Fatalf("Send after establishment wrote %d bytes (%s), want 0", n, seg.Flags)
	}
}

func mustSegment(t *testing.T, b []byte, payloadLen int) Segment {
	t.Helper()
	frame, err := NewFrame(b)
	if err != nil {
		t.Fatal("parse TCP frame:", err)
	}
	return frame.Segment(payloadLen)
}

func sendDataFull(t *testing.T, client, server *Handler, data, packetBuf []byte) {
	n, err := client.Write(data)
	if err != nil {
		t.Fatal("client write:", err)
	} else if n != len(data) {
		t.Fatal("expected client to write full data packet")
	}
	n, err = client.Send(packetBuf)
	if err != nil {
		t.Fatal("client sending:", err)
	} else if n < len(data)+sizeHeaderTCP {
		t.Fatal("expected client to send full data packet", n, len(data)+sizeHeaderTCP)
	}
	err = server.Recv(packetBuf[:n])
	if err != nil {
		t.Fatal("server receiving:", err)
	} else if server.BufferedInput() != len(data) {
		t.Fatal("server did not receive full data packet", server.BufferedInput(), len(data))
	}
	clear(packetBuf)
	n, err = server.Read(packetBuf)
	if err != nil {
		t.Fatal("server read:", err)
	} else if n != len(data) {
		t.Fatal("expected server to read full data packet")
	} else if !bytes.Equal(packetBuf[:n], data) {
		t.Fatal("server received unexpected data")
	}
}

func newHandler(t *testing.T, mtu, mintaxpackets int) *Handler {
	h := new(Handler)
	err := h.SetBuffers(make([]byte, mtu), make([]byte, mtu), mintaxpackets)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func setupClientServer(t *testing.T, rng *rand.Rand, client, server *Handler) {
	// Ensure buffer sizes are OK with reused buffers.
	err := client.SetBuffers(nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = server.OpenListen(uint16(rng.Uint32()), 0)
	if err != nil {
		t.Fatal(err)
	}
	err = client.OpenActive(uint16(rng.Uint32()), server.LocalPort(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !client.AwaitingSynSend() {
		t.Fatal("client in wrong state")
	}
	if !server.AwaitingSynAck() {
		t.Fatal("server in wrong state")
	}
}

func establish(t *testing.T, client, server *Handler, packetBuf []byte) {
	if client.State() != StateClosed {
		t.Fatal("client in wrong state")
	} else if server.State() != StateListen {
		t.Fatal("server in wrong state")
	}
	clear(packetBuf)

	// Commence 3-way handshake: client sends SYN, server sends SYN-ACK, client sends ACK.

	// Client sends SYN.
	n, err := client.Send(packetBuf)
	if err != nil {
		t.Fatal("client sending:", err)
	} else if n < sizeHeaderTCP {
		t.Fatal("expected client to send SYN packet")
	} else if client.State() != StateSynSent {
		t.Fatal("client did not transition to SynSent state:", client.State().String())
	}
	err = server.Recv(packetBuf[:n]) // Server receives SYN.
	if err != nil {
		t.Fatal(err)
	} else if server.State() != StateSynRcvd {
		t.Fatal("server did not transition to SynReceived state:", server.State().String())
	}
	clear(packetBuf)
	// Server sends SYNACK response to client's SYN.
	n, err = server.Send(packetBuf)
	if err != nil {
		t.Fatal("server sending:", err)
	} else if n < sizeHeaderTCP {
		t.Fatal("expected server to send SYNACK packet")
	} else if server.State() != StateSynRcvd {
		t.Fatal("server should remain in SynReceived state:", server.State().String())
	}
	err = client.Recv(packetBuf[:n]) // Client receives SYNACK, is established but must send ACK.
	if err != nil {
		t.Fatal(err)
	} else if client.State() != StateEstablished {
		t.Fatal("client did not transition to Established state:", client.State().String())
	}

	clear(packetBuf)
	n, err = client.Send(packetBuf) // Client sends ACK.
	if err != nil {
		t.Fatal("client sending ACK:", err)
	} else if n < sizeHeaderTCP {
		t.Fatal("expected client to send ACK packet")
	} else if client.State() != StateEstablished {
		t.Fatal("client should remain in Established state:", client.State().String())
	}
	err = server.Recv(packetBuf[:n]) // Server receives ACK.
	if err != nil {
		t.Fatal(err)
	} else if server.State() != StateEstablished {
		t.Fatal("server did not transition to Established state on ACK receive:", server.State().String())
	}
}

// TestHandler_MSSHonored verifies that the server respects the MSS option from
// the client's SYN when sending data segments. The client uses a small packet
// buffer for its SYN (advertising MSS=100), and the server should not send
// segments with more than 100 bytes of payload.
func TestHandler_MSSHonored(t *testing.T) {
	const mtu = ethernet.MaxMTU
	rng := rand.New(rand.NewSource(0))
	client, server := newHandler(t, mtu, 3), newHandler(t, mtu, 3)
	setupClientServer(t, rng, client, server)

	// Use a 120-byte buffer for client SYN so MSS option = 120 - 20 = 100.
	var smallBuf [120]byte
	var largeBuf [mtu]byte

	// Client sends SYN (MSS=100 in TCP options).
	n, err := client.Send(smallBuf[:])
	if err != nil {
		t.Fatal("client SYN:", err)
	}
	err = server.Recv(smallBuf[:n])
	if err != nil {
		t.Fatal("server recv SYN:", err)
	}

	// Server sends SYN-ACK.
	clear(largeBuf[:])
	n, err = server.Send(largeBuf[:])
	if err != nil {
		t.Fatal("server SYN-ACK:", err)
	}
	err = client.Recv(largeBuf[:n])
	if err != nil {
		t.Fatal("client recv SYN-ACK:", err)
	}

	// Client sends ACK.
	clear(largeBuf[:])
	n, err = client.Send(largeBuf[:])
	if err != nil {
		t.Fatal("client ACK:", err)
	}
	err = server.Recv(largeBuf[:n])
	if err != nil {
		t.Fatal("server recv ACK:", err)
	}
	if server.State() != StateEstablished {
		t.Fatal("server not established:", server.State())
	}

	// Write 200 bytes to server's TX buffer.
	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i)
	}
	nw, err := server.Write(data)
	if err != nil {
		t.Fatal("server write:", err)
	} else if nw != 200 {
		t.Fatal("server write short:", nw)
	}

	// Server sends data — should be capped at client's MSS (100).
	clear(largeBuf[:])
	n, err = server.Send(largeBuf[:])
	if err != nil {
		t.Fatal("server send data:", err)
	} else if n == 0 {
		t.Fatal("server sent nothing")
	}

	tfrm, err := NewFrame(largeBuf[:n])
	if err != nil {
		t.Fatal("parse server frame:", err)
	}
	payload := tfrm.Payload()
	const clientMSS = 100
	if len(payload) > clientMSS {
		t.Errorf("server sent %d bytes payload, want <= %d (client MSS)", len(payload), clientMSS)
	}
}

func clear[E any, T []E](s T) {
	var zero E
	for i := range s {
		s[i] = zero
	}
}

// TestTxBufferFreedOnACK tests that the TX buffer is freed when ACKs are received.
// This is a regression test for https://github.com/soypat/lneto/issues/22
// where ringTx.sentoff and ringTx.sentend were not being updated when ACKs
// were received, causing AvailableOutput() to return 0 indefinitely after
// the initial buffer was consumed.
func TestTxBufferFreedOnACK(t *testing.T) {
	const mtu = 256
	const maxpackets = 4
	const txBufSize = 128 // Small TX buffer to easily fill it
	rng := rand.New(rand.NewSource(42))

	// Create handlers with small TX buffers to easily trigger the issue.
	client := new(Handler)
	server := new(Handler)
	err := client.SetBuffers(make([]byte, txBufSize), make([]byte, mtu), maxpackets)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(make([]byte, txBufSize), make([]byte, mtu), maxpackets)
	if err != nil {
		t.Fatal(err)
	}

	// Setup and establish connection.
	err = server.OpenListen(uint16(rng.Uint32()), 0)
	if err != nil {
		t.Fatal(err)
	}
	err = client.OpenActive(uint16(rng.Uint32()), server.LocalPort(), 0)
	if err != nil {
		t.Fatal(err)
	}

	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	// Record initial available space.
	initialAvailable := client.FreeOutput()
	if initialAvailable == 0 {
		t.Fatal("expected non-zero initial available output")
	}

	// Write data to fill a significant portion of the TX buffer.
	data := make([]byte, txBufSize/2)
	for i := range data {
		data[i] = byte(i)
	}
	n, err := client.Write(data)
	if err != nil {
		t.Fatal("client write:", err)
	} else if n != len(data) {
		t.Fatalf("expected to write %d bytes, wrote %d", len(data), n)
	}

	// Available space should have decreased.
	afterWriteAvailable := client.FreeOutput()
	if afterWriteAvailable >= initialAvailable {
		t.Fatalf("expected available to decrease after write: before=%d, after=%d",
			initialAvailable, afterWriteAvailable)
	}

	// Client sends DATA packet.
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending data:", err)
	}
	if n < len(data)+sizeHeaderTCP {
		t.Fatal("expected client to send full data packet")
	}
	dataPacket := append([]byte(nil), rawbuf[:n]...)

	// After sending, data moves from "unsent" to "sent" - available should still be reduced
	// until we receive an ACK.
	afterSendAvailable := client.FreeOutput()

	// Server receives DATA.
	err = server.Recv(dataPacket)
	if err != nil {
		t.Fatal("server receiving data:", err)
	}

	// Server sends ACK.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending ACK:", err)
	}
	ackPacket := append([]byte(nil), rawbuf[:n]...)

	// Client receives ACK - this is where the bug manifests.
	// Without the fix, the TX buffer's sentoff/sentend are not updated,
	// so AvailableOutput() remains low.
	err = client.Recv(ackPacket)
	if err != nil {
		t.Fatal("client receiving ACK:", err)
	}

	// THE BUG: After receiving ACK, the TX buffer should be freed.
	// Without the fix, AvailableOutput() stays at the post-send value.
	afterAckAvailable := client.FreeOutput()

	if afterAckAvailable <= afterSendAvailable {
		t.Fatalf("BUG (issue #22): TX buffer not freed after receiving ACK\n"+
			"AvailableOutput() after send: %d\n"+
			"AvailableOutput() after ACK:  %d\n"+
			"Expected available space to increase after ACK is received.\n"+
			"The ringTx.sentoff and ringTx.sentend fields are not being updated\n"+
			"because ringTx.RecvACK() is not called when ACKs are received.",
			afterSendAvailable, afterAckAvailable)
	}

	// Should be back to (approximately) initial available space.
	if afterAckAvailable < initialAvailable-10 { // Allow small margin for overhead
		t.Fatalf("expected available to return close to initial: initial=%d, afterAck=%d",
			initialAvailable, afterAckAvailable)
	}
}

// TestHandler_KeepaliveACKed verifies a keepalive (SEQ=RCV.NXT-1) is answered
// with an ACK (RFC 9293 §3.8.4, RFC 1122 §4.2.3.6). Without one the peer counts
// the keepalive as unanswered and eventually drops the connection.
func TestHandler_KeepaliveACKed(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	scb := server.ControlBlock()
	keepalive := make([]byte, sizeHeaderTCP)
	frame, _ := NewFrame(keepalive)
	frame.SetSourcePort(client.LocalPort())
	frame.SetDestinationPort(server.LocalPort())
	frame.SetSegment(Segment{SEQ: scb.RecvNext() - 1, ACK: scb.SendNext(), WND: mtu, Flags: FlagACK}, 5)
	if err := server.Recv(keepalive); err != nil {
		t.Fatal(err)
	}
	n, err := server.Send(buf[:])
	if err != nil {
		t.Fatal(err)
	} else if n == 0 {
		t.Fatal("keepalive not acknowledged")
	}
	if got := mustSegment(t, buf[:n], 0); got.ACK != scb.RecvNext() || !got.Flags.HasAny(FlagACK) {
		t.Fatalf("keepalive reply %v, want ACK of RCV.NXT %d", got, scb.RecvNext())
	}
}

// A keepalive-shaped segment before synchronization must go through segment validation.
// In SYN-RECEIVED it was taken for a keepalive: Recv accepted it and queued a plain ACK.
func TestHandler_KeepaliveOnlySynchronized(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
	var buf [mtu]byte
	n, _ := client.Send(buf[:])
	if err := server.Recv(buf[:n]); err != nil {
		t.Fatal(err)
	} else if _, err = server.Send(buf[:]); err != nil || server.State() != StateSynRcvd {
		t.Fatalf("SYN-ACK: %v, state %s", err, server.State())
	}
	scb := server.ControlBlock()
	keepalive := make([]byte, sizeHeaderTCP)
	frame, _ := NewFrame(keepalive)
	frame.SetSourcePort(client.LocalPort())
	frame.SetDestinationPort(server.LocalPort())
	frame.SetSegment(Segment{SEQ: scb.RecvNext() - 1, ACK: scb.SendNext(), WND: mtu, Flags: FlagACK}, 5)
	if err := server.Recv(keepalive); err == nil {
		t.Fatal("keepalive-shaped segment accepted in SYN-RECEIVED")
	}
}

// TestHandler_ZeroWindowProbeACKed verifies a probe arriving after a zero window
// was advertised for a full receive buffer is refused and acknowledged with the
// current window instead of being silently dropped, while an RST at RCV.NXT
// still resets the connection (RFC 9293 §3.10.7.4, MUST-66).
func TestHandler_ZeroWindowProbeACKed(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	if err := server.SetBuffers(nil, make([]byte, 256), 0); err != nil {
		t.Fatal(err)
	}
	setupClientServer(t, rand.New(rand.NewSource(99)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	fill := make([]byte, server.FreeInput())
	if _, err := client.Write(fill); err != nil {
		t.Fatal(err)
	}
	n, err := client.Send(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Recv(buf[:n]); err != nil {
		t.Fatal(err)
	}
	n, err = server.Send(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	zeroACK := mustSegment(t, buf[:n], 0)
	if zeroACK.WND != 0 {
		t.Fatalf("want zero-window ACK, got %v", zeroACK)
	}
	probe := func(flags Flags) []byte {
		pkt := make([]byte, sizeHeaderTCP+1)
		frame, _ := NewFrame(pkt)
		frame.SetSourcePort(client.LocalPort())
		frame.SetDestinationPort(server.LocalPort())
		frame.SetSegment(Segment{SEQ: zeroACK.ACK, ACK: zeroACK.SEQ, WND: mtu, Flags: flags, DATALEN: 1}, 5)
		return pkt
	}
	if err := server.Recv(probe(FlagACK)); err == nil {
		t.Fatal("probe accepted by full buffer")
	}
	n, err = server.Send(buf[:])
	if err != nil || n != sizeHeaderTCP {
		t.Fatalf("probe reply: Send = %d, %v; want %d", n, err, sizeHeaderTCP)
	} else if mustSegment(t, buf[:n], 0) != zeroACK {
		t.Fatalf("probe reply = %v; want %v", mustSegment(t, buf[:n], 0), zeroACK)
	}
	if server.BufferedInput() != len(fill) || server.ControlBlock().RecvNext() != zeroACK.ACK {
		t.Fatal("refused probe changed buffered data or RCV.NXT")
	}
	if err := server.Recv(probe(FlagRST | FlagACK)); err == nil || server.State() != StateClosed {
		t.Fatalf("RST at RCV.NXT: Recv = %v, state %s; want the connection reset", err, server.State())
	}
}

// TestHandler_ZeroWindowProbeGate verifies a sender stalled by a closed peer
// window probes it only when a Policy is installed to resend the probe and is
// not holding new data back.
func TestHandler_ZeroWindowProbeGate(t *testing.T) {
	const mtu = ethernet.MaxMTU
	for _, tc := range []struct {
		name      string
		policy    *recordingPolicy
		txLimit   Size
		close     bool
		noRoom    bool
		wantProbe bool
	}{
		{name: "policy", policy: newRecordingPolicy(), txLimit: TransmitUnlimited, wantProbe: true},
		{name: "write-then-close", policy: newRecordingPolicy(), txLimit: TransmitUnlimited, close: true, wantProbe: true},
		{name: "no-policy"},
		{name: "new-data-held", policy: newRecordingPolicy(), txLimit: 0},
		// A buffer that only fits the header sends no probe. Panicked writing its octet past the buffer.
		{name: "no-room", policy: newRecordingPolicy(), txLimit: TransmitUnlimited, noRoom: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
			if err := server.SetBuffers(nil, make([]byte, 256), 0); err != nil {
				t.Fatal(err)
			}
			if tc.policy != nil {
				client.SetPolicy(tc.policy)
			}
			setupClientServer(t, rand.New(rand.NewSource(3)), client, server)
			var buf [mtu]byte
			establish(t, client, server, buf[:])
			if _, err := client.Write(make([]byte, 512)); err != nil {
				t.Fatal(err)
			}
			for _, h := range [][2]*Handler{{client, server}, {server, client}} { // Fill window, zero-window ACK.
				n, err := h[0].Send(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				if err := h[1].Recv(buf[:n]); err != nil {
					t.Fatal(err)
				}
			}
			if tc.policy != nil {
				tc.policy.txLimit = tc.txLimit
			}
			if tc.close {
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			}
			wantN := 0
			if tc.wantProbe {
				wantN = sizeHeaderTCP + 1
			}
			size := mtu
			if tc.noRoom {
				size = sizeHeaderTCP
			}
			n, err := client.Send(buf[:size:size])
			if err != nil || n != wantN {
				t.Fatalf("stalled Send = %d, %v; want %d", n, err, wantN)
			}
		})
	}
}

// TestWindowUpdateAfterRead verifies that after the application reads data from
// a full receive buffer (Window=0), the TCP stack queues a window update ACK
// so the remote peer can resume sending. This is a regression test for a
// zero-window deadlock: without proactive window updates, the remote peer stays
// stuck at Window=0 indefinitely after the app frees buffer space via Read().
func TestWindowUpdateAfterRead(t *testing.T) {
	const rxBufSize = 256
	const mtu = ethernet.MaxMTU
	const maxpackets = 4
	rng := rand.New(rand.NewSource(99))

	client := new(Handler)
	server := new(Handler)
	// Server gets a small RX buffer so we can fill it easily.
	err := client.SetBuffers(make([]byte, mtu), make([]byte, mtu), maxpackets)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(make([]byte, mtu), make([]byte, rxBufSize), maxpackets)
	if err != nil {
		t.Fatal(err)
	}

	err = server.OpenListen(uint16(rng.Uint32()), 0)
	if err != nil {
		t.Fatal(err)
	}
	err = client.OpenActive(uint16(rng.Uint32()), server.LocalPort(), 0)
	if err != nil {
		t.Fatal(err)
	}

	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	// Every way of consuming input must queue the window update.
	for _, consume := range []string{"Read", "ReadDiscard"} {
		// Fill the server's RX buffer completely (without reading).
		fillData := make([]byte, server.FreeInput())
		n, err := client.Write(fillData)
		if err != nil {
			t.Fatal("client write:", err)
		} else if n != len(fillData) {
			t.Fatal("short write")
		}
		clear(rawbuf[:])
		n, err = client.Send(rawbuf[:])
		if err != nil {
			t.Fatal("client send:", err)
		}
		err = server.Recv(rawbuf[:n])
		if err != nil {
			t.Fatal("server recv:", err)
		}
		if server.FreeInput() != 0 {
			t.Fatalf("expected server RX buffer full, got %d free", server.FreeInput())
		}

		// Server sends ACK — should advertise Window=0.
		clear(rawbuf[:])
		n, err = server.Send(rawbuf[:])
		if err != nil {
			t.Fatal("server send ACK:", err)
		}
		if n == 0 {
			t.Fatal("expected server to send ACK for received data")
		}
		zeroWndFrm, _ := NewFrame(rawbuf[:n])
		if wnd := zeroWndFrm.WindowSize(); wnd != 0 {
			t.Fatalf("expected Window=0 in ACK, got %d", wnd)
		}

		// Verify no pending segment before Read (nothing to send).
		clear(rawbuf[:])
		n, err = server.Send(rawbuf[:])
		if err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatal("expected no pending segment before Read")
		}

		// App consumes ALL data from server, freeing the entire buffer.
		if consume == "Read" {
			n, err = server.Read(make([]byte, rxBufSize))
		} else {
			n, err = server.ReadDiscard(rxBufSize)
		}
		if err != nil {
			t.Fatalf("server %s: %v", consume, err)
		}
		if n != len(fillData) {
			t.Fatalf("%s consumed %d, expected %d", consume, n, len(fillData))
		}

		// Server should now have a pending window update ACK.
		clear(rawbuf[:])
		n, err = server.Send(rawbuf[:])
		if err != nil {
			t.Fatal("server send window update:", err)
		}
		if n == 0 {
			t.Fatalf("BUG: no window update sent after %s freed buffer space from Window=0", consume)
		}
		wndFrm, _ := NewFrame(rawbuf[:n])
		if wnd := wndFrm.WindowSize(); wnd == 0 {
			t.Fatal("BUG: window update ACK still has Window=0")
		}
		t.Logf("%s: window update sent: Window=%d (buffer free=%d)", consume, wndFrm.WindowSize(), server.FreeInput())
		// Client learns of the open window so the next round can refill it.
		if err = client.Recv(rawbuf[:n]); err != nil {
			t.Fatal("client recv window update:", err)
		}
	}
}

// TestWindowUpdateSWSAvoidance verifies that small reads that free less than
// half the buffer do NOT trigger a window update (Silly Window Syndrome avoidance).
func TestWindowUpdateSWSAvoidance(t *testing.T) {
	const rxBufSize = 256
	const mtu = ethernet.MaxMTU
	const maxpackets = 4
	rng := rand.New(rand.NewSource(77))

	client := new(Handler)
	server := new(Handler)
	err := client.SetBuffers(make([]byte, mtu), make([]byte, mtu), maxpackets)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(make([]byte, mtu), make([]byte, rxBufSize), maxpackets)
	if err != nil {
		t.Fatal(err)
	}

	err = server.OpenListen(uint16(rng.Uint32()), 0)
	if err != nil {
		t.Fatal(err)
	}
	err = client.OpenActive(uint16(rng.Uint32()), server.LocalPort(), 0)
	if err != nil {
		t.Fatal(err)
	}

	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	// Fill most of the server's RX buffer (leave a tiny amount free).
	fillSize := server.FreeInput() - 10
	fillData := make([]byte, fillSize)
	for i := range fillData {
		fillData[i] = byte(i)
	}
	n, err := client.Write(fillData)
	if err != nil {
		t.Fatal("client write:", err)
	} else if n != len(fillData) {
		t.Fatal("short write")
	}
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client send:", err)
	}
	err = server.Recv(rawbuf[:n])
	if err != nil {
		t.Fatal("server recv:", err)
	}

	// Server sends ACK with small window.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("expected ACK")
	}
	// Client receives the ACK so its send window is updated.
	err = client.Recv(rawbuf[:n])
	if err != nil {
		t.Fatal(err)
	}

	// App reads a small amount (less than half the buffer).
	smallRead := make([]byte, rxBufSize/4)
	n, err = server.Read(smallRead)
	if err != nil {
		t.Fatal("server read:", err)
	}
	if n == 0 {
		t.Fatal("expected to read data")
	}

	// Because freed space < bufSize/2, no window update should be queued.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Logf("NOTE: window update sent after small read (freed %d of %d buffer)", len(smallRead), rxBufSize)
		// This is acceptable if the threshold is met, but for SWS avoidance
		// we expect no update when the freed increment is < bufSize/2.
		freeAfterRead := Size(server.FreeInput())
		if freeAfterRead < Size(rxBufSize/2) {
			t.Fatalf("SWS violation: window update sent when free=%d < bufSize/2=%d", freeAfterRead, rxBufSize/2)
		}
	}
}

// TestWriteAfterRemoteFIN verifies that when a remote peer sends FIN (entering
// CLOSE_WAIT on our side), we can still write and send data before closing.
// This is a regression test for a panic in sentlist.AddPacket caused by
// PendingSegment returning DATALEN=0 while Handler.Send calls MakePacket with
// available > 0, creating degenerate zero-data packets in the sent queue.
//
// The sequence that triggers the panic:
//  1. Connection established
//  2. Remote sends FIN,ACK → local enters CLOSE_WAIT
//  3. Application writes data to TX buffer
//  4. Handler.Send() is called: PendingSegment sets PSH because payloadLen>0,
//     then zeroes payloadLen because !established → DATALEN=0 but ok=true
//  5. MakePacket called with zero-length buffer → creates {off:0,end:0} entry
//  6. Handler.Send() called again → same thing → AddPacket panics because
//     off=0 but lastPkt.end=0 != bufsize
func TestWriteAfterRemoteFIN(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(11))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	if server.State() != StateEstablished {
		t.Fatal("server not established:", server.State())
	}

	// Client initiates close (sends FIN).
	err := client.Close()
	if err != nil {
		t.Fatal("client close:", err)
	}
	clear(rawbuf[:])
	n, err := client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending FIN:", err)
	}
	if n < sizeHeaderTCP {
		t.Fatal("expected FIN packet")
	}
	if client.State() != StateFinWait1 {
		t.Fatal("client not in FIN_WAIT_1:", client.State())
	}

	// Server receives FIN → enters CLOSE_WAIT.
	err = server.Recv(rawbuf[:n])
	if err != nil {
		t.Fatal("server receiving FIN:", err)
	}
	if server.State() != StateCloseWait {
		t.Fatal("server not in CLOSE_WAIT:", server.State())
	}

	// Application writes data (like an HTTP 404 response).
	responseData := []byte("HTTP/1.1 404 Not Found\r\n\r\n")
	nw, err := server.Write(responseData)
	if err != nil {
		t.Fatal("server write:", err)
	}
	if nw != len(responseData) {
		t.Fatal("short write:", nw)
	}

	// Server sends response — this should include the data, not panic.
	// The bug causes a panic on the second Send() call because the first
	// creates a degenerate zero-data packet in the sentlist.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server send 1:", err)
	}

	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server send 2:", err)
	}
}

// TestRSTinSynReceived verifies that a RST received during the SYN-RECEIVED
// state correctly reverts the connection to LISTEN per RFC 9293 §3.5.3.
// This is a regression test for a bug where RST segments in non-synchronized
// states were blocked by errRequireSequential, causing connection pool leaks.
func TestRSTinSynReceived(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(2))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte

	// Client sends SYN.
	clear(rawbuf[:])
	n, err := client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending SYN:", err)
	}
	if client.State() != StateSynSent {
		t.Fatal("client not in SynSent:", client.State())
	}

	// Server receives SYN → transitions to SYN-RECEIVED.
	err = server.Recv(rawbuf[:n])
	if err != nil {
		t.Fatal("server receiving SYN:", err)
	}
	if server.State() != StateSynRcvd {
		t.Fatal("server not in SynRcvd:", server.State())
	}

	// Server sends SYN,ACK.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending SYN,ACK:", err)
	}
	if n < sizeHeaderTCP {
		t.Fatal("expected SYN,ACK packet")
	}
	synackFrm, _ := NewFrame(rawbuf[:n])
	synackSeg := synackFrm.Segment(0)

	// Construct RST packet from client perspective (as if the remote peer
	// rejected the connection). SEQ = ACK from SYN,ACK, no ACK flag, no payload.
	clear(rawbuf[:])
	rstFrm, err := NewFrame(rawbuf[:])
	if err != nil {
		t.Fatal("new frame:", err)
	}
	rstSeg := Segment{
		SEQ:   synackSeg.ACK, // SEQ = server's ACK value = in window.
		Flags: FlagRST,
	}
	rstFrm.SetSourcePort(client.localPort)
	rstFrm.SetDestinationPort(server.localPort)
	rstFrm.SetSegment(rstSeg, 5)
	rstFrm.SetUrgentPtr(0)

	// Server receives RST → should revert to LISTEN per RFC 9293 §3.5.3.
	err = server.Recv(rawbuf[:sizeHeaderTCP])
	if !IsDroppedErr(err) {
		t.Fatal("expected drop segment error from RST recv, got:", err)
	}
	if server.State() != StateListen {
		t.Fatalf("expected server LISTEN after RST in SYN-RECEIVED, got %s", server.State())
	}
	if server.scb.HasPending() {
		t.Fatal("server should have no pending segments after RST")
	}

	// A client on another port must be able to connect to the listener.
	client2 := newHandler(t, mtu, maxpackets)
	err = client2.OpenActive(client.LocalPort()+1, server.LocalPort(), 1000)
	if err != nil {
		t.Fatal("second client open:", err)
	}
	establish(t, client2, server, rawbuf[:])
	if server.RemotePort() != client2.LocalPort() {
		t.Fatalf("want remote port %d, got %d", client2.LocalPort(), server.RemotePort())
	}
}

// TestBufferNotClearedOnPassiveClose tests that data remains readable after
// the TCP connection is closed by the remote peer. This is a regression test
// for a bug where the receive buffer was cleared when the connection transitioned
// to CLOSED state, causing data loss.
//
// The sequence is:
//  1. Server sends DATA + initiates close (FIN)
//  2. Client receives data, enters CLOSE_WAIT
//  3. Client sends ACK, then FIN+ACK (enters LAST_ACK)
//  4. Server sends final ACK
//  5. Client receives ACK in LAST_ACK -> state becomes CLOSED
//  6. At this point, client.Read() should still return the buffered data
//
// The bug was that reset() cleared bufRx when state became CLOSED.
func TestBufferNotClearedOnPassiveClose(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(1))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	// Server writes data to be sent.
	data := []byte("hello world - this data should survive close")
	n, err := server.Write(data)
	if err != nil {
		t.Fatal("server write:", err)
	} else if n != len(data) {
		t.Fatal("expected server to write full data")
	}

	// Server sends DATA packet.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending data:", err)
	} else if n < len(data)+sizeHeaderTCP {
		t.Fatal("expected server to send full data packet")
	}
	dataPacket := append([]byte(nil), rawbuf[:n]...) // Save for later use.

	// Client receives DATA.
	err = client.Recv(dataPacket)
	if err != nil {
		t.Fatal("client receiving data:", err)
	}
	if client.BufferedInput() != len(data) {
		t.Fatalf("client did not buffer data: got %d, want %d", client.BufferedInput(), len(data))
	}

	// Server initiates close (will send FIN on next Send).
	err = server.Close()
	if err != nil {
		t.Fatal("server close:", err)
	}

	// Server sends FIN (enters FIN_WAIT_1).
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending FIN:", err)
	}
	if server.State() != StateFinWait1 {
		t.Fatalf("expected server in FIN_WAIT_1, got %s", server.State())
	}
	finPacket := append([]byte(nil), rawbuf[:n]...)

	// Client receives FIN (enters CLOSE_WAIT).
	err = client.Recv(finPacket)
	if err != nil {
		t.Fatal("client receiving FIN:", err)
	}
	if client.State() != StateCloseWait {
		t.Fatalf("expected client in CLOSE_WAIT, got %s", client.State())
	}

	// Client sends ACK for FIN.
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending ACK:", err)
	}
	ackPacket := append([]byte(nil), rawbuf[:n]...)

	// Server receives ACK (enters FIN_WAIT_2).
	err = server.Recv(ackPacket)
	if err != nil {
		t.Fatal("server receiving ACK:", err)
	}
	if server.State() != StateFinWait2 {
		t.Fatalf("expected server in FIN_WAIT_2, got %s", server.State())
	}

	// Client initiates its own close (will send FIN on next Send).
	err = client.Close()
	if err != nil {
		t.Fatal("client close:", err)
	}

	// Client sends FIN (enters LAST_ACK).
	clear(rawbuf[:])
	n, err = client.Send(rawbuf[:])
	if err != nil {
		t.Fatal("client sending FIN:", err)
	}
	if client.State() != StateLastAck {
		t.Fatalf("expected client in LAST_ACK, got %s", client.State())
	}
	clientFinPacket := append([]byte(nil), rawbuf[:n]...)

	// Server receives client's FIN (enters TIME_WAIT).
	err = server.Recv(clientFinPacket)
	if err != nil {
		t.Fatal("server receiving client FIN:", err)
	}
	if server.State() != StateTimeWait {
		t.Fatalf("expected server in TIME_WAIT, got %s", server.State())
	}

	// Server sends final ACK.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server sending final ACK:", err)
	}
	finalAckPacket := append([]byte(nil), rawbuf[:n]...)
	if client.BufferedInput() == 0 {
		t.Fatal("emptied buffer")
	}
	// Client receives final ACK (should enter CLOSED).
	// This is where the bug manifests: the buffer gets cleared.
	err = client.Recv(finalAckPacket)
	// Note: client.Recv returns net.ErrClosed when state becomes CLOSED, that's expected.
	if err != nil && err.Error() != "use of closed network connection" {
		t.Fatal("client receiving final ACK:", err)
	}
	if client.State() != StateClosed {
		t.Fatalf("expected client in CLOSED, got %s", client.State())
	}

	// THE BUG: At this point, the data should still be readable, but the
	// buffer was cleared by reset() when state transitioned to CLOSED.
	//
	// This test will FAIL until the bug is fixed.
	readBuf := make([]byte, mtu)
	n, err = client.Read(readBuf)
	if err != nil && n == 0 {
		t.Fatalf("BUG: Could not read buffered data after connection closed: %v\n"+
			"Expected to read %d bytes of data that was received before the connection closed.\n"+
			"The receive buffer was incorrectly cleared when the connection transitioned to CLOSED state.",
			err, len(data))
	}
	if n != len(data) {
		t.Fatalf("read wrong amount: got %d, want %d", n, len(data))
	}
	if !bytes.Equal(readBuf[:n], data) {
		t.Fatalf("read wrong data: got %q, want %q", readBuf[:n], data)
	}
}

// TestChallengeACKWithBufferedData verifies that a challenge ACK triggered by
// an out-of-order segment does not corrupt the TX sentlist when there is
// buffered data waiting to be sent.
//
// This is a regression test for a panic in sentlist.AddPacket:
//
//	"new sent packet offset must match last sent packet end"
//
// The sequence that triggers the panic:
//  1. Connection established, both sides ESTABLISHED
//  2. Application writes data to TX buffer
//  3. Out-of-order segment arrives → challengeAck flag set
//  4. Handler.Send() called: PendingSegment returns challenge ACK (DATALEN=0)
//     but available > 0, so MakePacket is called with zero-length buffer →
//     creates degenerate {off:0,end:0,size:0} entry in sentlist
//  5. Handler.Send() called again → AddPacket panics because off=0 but
//     lastPkt.end=0 != bufsize
func TestChallengeACKWithBufferedData(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 3
	rng := rand.New(rand.NewSource(42))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	if server.State() != StateEstablished {
		t.Fatal("server not established:", server.State())
	}

	// Buffer data on the server side for transmission.
	responseData := []byte("HTTP/1.1 200 OK\r\n\r\nhello")
	nw, err := server.Write(responseData)
	if err != nil {
		t.Fatal("server write:", err)
	}
	if nw != len(responseData) {
		t.Fatal("short write:", nw)
	}

	// Craft an out-of-order segment from the client to trigger a challenge ACK.
	// Use a real client packet as template: client sends a normal ACK, then we
	// corrupt the SEQ field to be 3 bytes ahead of what the server expects.
	clear(rawbuf[:])
	n, err := client.Send(rawbuf[:])
	if n >= sizeHeaderTCP {
		// There was a pending ACK from establishment. Deliver it first so server
		// state is clean, then craft the bad segment.
		_ = server.Recv(rawbuf[:n])
	}

	// Build an out-of-order segment: valid ports, valid ACK, but SEQ is wrong.
	clear(rawbuf[:])
	oooFrame, _ := NewFrame(rawbuf[:sizeHeaderTCP])
	oooFrame.SetSourcePort(client.LocalPort())
	oooFrame.SetDestinationPort(server.LocalPort())
	oooFrame.SetSeq(server.scb.rcv.NXT + 3) // 3 bytes ahead of expected.
	oooFrame.SetAck(server.scb.snd.UNA)
	oooFrame.SetSegment(Segment{
		SEQ:   server.scb.rcv.NXT + 3,
		ACK:   server.scb.snd.UNA,
		Flags: FlagACK,
		WND:   1024,
	}, 5)

	// Server receives the out-of-order segment. This sets challengeAck=true
	// and returns an error (errRequireSequential), which is expected.
	err = server.Recv(rawbuf[:sizeHeaderTCP])
	if err == nil {
		t.Fatal("expected error from out-of-order segment")
	}
	if !server.scb.pendingChallengeAck() {
		t.Fatal("challengeAck flag not set after out-of-order segment")
	}
	if server.State() != StateEstablished {
		t.Fatal("server should remain ESTABLISHED, got:", server.State())
	}

	// First Send: should emit the challenge ACK without panicking.
	// The bug causes MakePacket to be called with zero-length buffer here.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server send 1 (challenge ACK):", err)
	}
	if n < sizeHeaderTCP {
		t.Fatal("expected challenge ACK packet")
	}

	// Second Send: should send the buffered data without panicking.
	// The bug panics here in AddPacket due to the degenerate sentlist entry.
	clear(rawbuf[:])
	n, err = server.Send(rawbuf[:])
	if err != nil {
		t.Fatal("server send 2 (data):", err)
	}
	if n <= sizeHeaderTCP {
		t.Fatal("expected data packet, got header-only")
	}
}

// TestHandler_RetransmitAfter3DupACKs verifies three duplicate ACKs resend the
// oldest unacknowledged data, also when a Policy holds new data back, which
// stays held: a resend is not new data.
func TestHandler_RetransmitAfter3DupACKs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy *recordingPolicy
	}{
		{name: "no-policy"},
		{name: "new-data-held", policy: newRecordingPolicy()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				mtu        = 1500
				maxpackets = 3
			)
			rng := rand.New(rand.NewSource(42))

			client := newHandler(t, mtu, maxpackets)
			server := newHandler(t, mtu, maxpackets)
			if tc.policy != nil {
				client.SetPolicy(tc.policy)
			}
			setupClientServer(t, rng, client, server)
			var pkt [mtu]byte
			establish(t, client, server, pkt[:])

			// Client sends some data in flight.
			payload := []byte("0123456789")

			written, err := client.Write(payload)
			if err != nil || written != len(payload) {
				t.Fatalf("client.Write failed: %v len=%d", err, written)
			}

			n, err := client.Send(pkt[:])
			if err != nil {
				t.Fatalf("client.Send initial data: %v", err)
			}
			if n <= sizeHeaderTCP {
				t.Fatalf("expected non-empty data packet; got %d", n)
			}
			// Server does NOT receive the intended packet, but rather the retransmission later on.
			// no server.Recv(pkt[:n]) -> Packet loss.
			if tc.policy != nil {
				tc.policy.txLimit = 0
				if _, err := client.Write([]byte("held")); err != nil {
					t.Fatal(err)
				}
			}

			// Simulate 3 duplicate ACKs (ACK == UNA, no progress).
			dup := server.scb.MakeDupACK()
			if !client.scb.IncomingIsDupACK(dup.ACK) {
				t.Fatal("MakeRetransmitDupACK return should be considered a duplicate ACK by remote")
			}
			for i := range 3 {
				fb, _ := NewFrame(pkt[:])
				fb.SetSourcePort(server.LocalPort())
				fb.SetDestinationPort(client.LocalPort())
				fb.SetSegment(dup, 5)

				if err := client.Recv(pkt[:sizeHeaderTCP]); err != nil {
					t.Fatalf("client.Recv dupACK #%d failed: %v", i+1, err)
				}
			}

			if client.scb.dupack != 3 {
				t.Fatalf("expected dupack=3; got %d", client.scb.dupack)
			}
			if !client.scb.HasPendingRetransmit() {
				t.Fatal("expected HasPendingRetransmit() true after 3 dupACKs")
			}

			oldUNA := client.scb.snd.UNA
			n, err = client.Send(pkt[:])
			if err != nil {
				t.Fatalf("client.Send retransmit failed: %v", err)
			}
			if n != sizeHeaderTCP+len(payload) {
				t.Fatalf("expected retransmit segment of %d bytes; got %d", sizeHeaderTCP+len(payload), n)
			} else if client.scb.HasPendingRetransmit() {
				t.Fatal("expected client to satisfy pending retransmit after single Send call")
			}

			retransmitFrame, _ := NewFrame(pkt[:n])
			rtSeg := retransmitFrame.Segment(0)
			if rtSeg.SEQ != oldUNA {
				t.Fatalf("retransmit SEQ = %d; expected UNA=%d", rtSeg.SEQ, oldUNA)
			}
			if !bytes.Equal(retransmitFrame.Payload(), payload) {
				t.Fatalf("retransmit payload %q, want %q", retransmitFrame.Payload(), payload)
			}
			if !rtSeg.Flags.HasAny(FlagACK) {
				t.Fatalf("retransmit missing ACK flag: %#v", rtSeg.Flags)
			}
			if client.scb.nRetransmit != 1 {
				t.Fatalf("expected scb.nRetransmit = 1; got %d", client.scb.nRetransmit)
			}

			// Ensure remote side can receive the retransmit frame.
			if err := server.Recv(pkt[:n]); err != nil {
				t.Fatalf("server.Recv retransmit packet failed: %v", err)
			}
			if tc.policy != nil {
				if n, err := client.Send(pkt[:]); n != 0 || err != nil {
					t.Fatalf("sent %d bytes (%v) of new data the Policy holds", n, err)
				}
			}
		})
	}
}

// TestHandler_RSTWithFastRetransmitOwed verifies a RST queued while a fast
// retransmit is owed carries no payload when the Policy's limit is 0.
func TestHandler_RSTWithFastRetransmitOwed(t *testing.T) {
	const mtu = 1500
	client, server := newHandler(t, mtu, 3), newHandler(t, mtu, 3)
	policy := newRecordingPolicy()
	client.SetPolicy(policy)
	setupClientServer(t, rand.New(rand.NewSource(42)), client, server)
	var pkt [mtu]byte
	establish(t, client, server, pkt[:])
	if _, err := client.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	client.Send(pkt[:]) // Lost.
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	client.ShutdownRead()
	client.Send(pkt[:]) // FIN, lost.
	policy.txLimit = 0
	dup := server.scb.MakeDupACK()
	for _, datalen := range []Size{0, 0, 0, 4} { // Three duplicate ACKs, then data the closed read side answers with RST.
		seg := dup
		seg.DATALEN = datalen
		frm, _ := NewFrame(pkt[:])
		frm.SetSourcePort(server.LocalPort())
		frm.SetDestinationPort(client.LocalPort())
		frm.SetSegment(seg, 5)
		if err := client.Recv(pkt[:sizeHeaderTCP+int(datalen)]); err != nil {
			t.Fatal(err)
		}
	}
	n, err := client.Send(pkt[:])
	frm, _ := NewFrame(pkt[:n])
	if seg := frm.Segment(len(frm.Payload())); err != nil || !seg.Flags.HasAny(FlagRST) || seg.DATALEN != 0 {
		t.Fatalf("sent %v (%v), want a RST without data", seg, err)
	}
}

func TestHandler_RetransmitAfterMultipleLossesBothDirections(t *testing.T) {
	const (
		mtu        = 1500
		maxpackets = 3
		loops      = 3
	)

	rng := rand.New(rand.NewSource(1))
	client := newHandler(t, mtu, maxpackets)
	server := newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var pkt [mtu]byte
	establish(t, client, server, pkt[:])
	sendWithLoss := func(sender, receiver *Handler, pay []byte) {
		n, err := sender.Write(pay)
		if err != nil || n != len(pay) {
			t.Fatalf("write failed: %v len=%d", err, n)
		}
		n, err = sender.Send(pkt[:])
		if err != nil {
			t.Fatalf("Send initial data: %v", err)
		} else if n <= sizeHeaderTCP {
			t.Fatalf("expected non-empty data packet; got %d", n)
		} else if sender.BufferedUnsent() > 0 {
			t.Fatal("buffer too small to send all data")
		}

		// Drop packet (simulate loss): NO receiver.Recv(pkt[:n]).

		// Three dupACKs from receiver side (its rcv state has not advanced).
		dup := receiver.scb.MakeDupACK()
		if !sender.scb.IncomingIsDupACK(dup.ACK) {
			t.Fatal("dup ACK not recognized as dupack by sender")
		}
		for i := range 3 {
			clear(pkt[:])
			fb, _ := NewFrame(pkt[:])
			fb.SetSourcePort(receiver.LocalPort())
			fb.SetDestinationPort(sender.LocalPort())
			fb.SetSegment(dup, 5)
			if !sender.scb.IncomingIsDupACK(dup.ACK) {
				t.Fatal("expected incoming segment to be dupack")
			}
			if err := sender.Recv(pkt[:sizeHeaderTCP]); err != nil {
				t.Fatalf("sender.Recv dupACK #%d failed: %v", i+1, err)
			}
		}
		t.Log("dupack", sender.scb.dupack)
		if sender.scb.dupack != 3 {
			t.Fatalf("expected dupack=3; got=%d", sender.scb.dupack)
		} else if !sender.scb.HasPendingRetransmit() {
			t.Fatal("expected pending retransmit after 3 dupacks")
		}

		// Now expect retransmission packet.
		oldUNA := sender.scb.snd.UNA
		clear(pkt[:])
		n, err = sender.Send(pkt[:])
		if err != nil {
			t.Fatalf("sender.Send retransmit failed: %v", err)
		} else if n <= sizeHeaderTCP {
			t.Fatalf("expected retransmit packet; got %d", n)
		} else if sender.scb.HasPendingRetransmit() {
			t.Error("after one retransmit should be satisfied")
		}
		retrFrm, _ := NewFrame(pkt[:n])
		seg := retrFrm.Segment(0)
		if seg.SEQ != oldUNA {
			t.Fatalf("retransmit SEQ=%d; want=%d", seg.SEQ, oldUNA)
		}
		// Receiver consumes retransmit
		if err := receiver.Recv(pkt[:n]); err != nil {
			t.Fatalf("receiver.Recv retransmit failed: %v", err)
		}
		if receiver.scb.dupack > 0 {
			t.Fatal("receiver has dupack", receiver.scb.dupack)
		}

		// Receiver ACKs, so sender progresses and dupack should reset.
		clear(pkt[:])
		n, err = receiver.Send(pkt[:])
		if err != nil {
			t.Fatalf("receiver.Send ACK after retransmit: %v", err)
		}
		if n > 0 {
			if err := sender.Recv(pkt[:n]); err != nil {
				t.Fatalf("sender.Recv ACK after retransmit: %v", err)
			}
		}
		if sender.scb.dupack != 0 {
			t.Fatalf("expected sender.dupack reset, got %d", sender.scb.dupack)
		}
	}

	// Do several losses in client->server direction
	for i := range loops {
		payload := fmt.Appendf(nil, "C->S loss %d", i)
		sendWithLoss(client, server, payload)
		sendWithLoss(client, server, payload)
		sendWithLoss(server, client, payload)
		sendWithLoss(client, server, payload)
		sendWithLoss(server, client, payload)
		sendWithLoss(server, client, payload)
	}
}

// driveToFinWait2 performs an active close from client: Close() → FIN, the
// server ACKs it (no FIN of its own), leaving client in FIN-WAIT-2.
func driveToFinWait2(t *testing.T, client, server *Handler, buf []byte) {
	t.Helper()
	if err := client.Close(); err != nil {
		t.Fatal("client close:", err)
	}
	clear(buf)
	n, err := client.Send(buf)
	if err != nil {
		t.Fatal("client send FIN:", err)
	}
	if client.State() != StateFinWait1 {
		t.Fatal("client not FIN-WAIT-1:", client.State())
	}
	if err := server.Recv(buf[:n]); err != nil {
		t.Fatal("server recv FIN:", err)
	}
	clear(buf)
	n, err = server.Send(buf) // pure ACK of the FIN.
	if err != nil {
		t.Fatal("server send ACK:", err)
	}
	if err := client.Recv(buf[:n]); err != nil {
		t.Fatal("client recv ACK:", err)
	}
	if client.State() != StateFinWait2 {
		t.Fatal("client not FIN-WAIT-2:", client.State())
	}
}

// serverSendData writes data on the server and emits it as one packet, returning
// the packet length in buf.
func serverSendData(t *testing.T, server *Handler, data, buf []byte) int {
	t.Helper()
	if _, err := server.Write(data); err != nil {
		t.Fatal("server write:", err)
	}
	clear(buf)
	n, err := server.Send(buf)
	if err != nil {
		t.Fatal("server send data:", err)
	}
	if n <= sizeHeaderTCP {
		t.Fatal("server emitted no data segment")
	}
	return n
}

// TestFinWait2_FullClose_RST: when the application is done in BOTH directions —
// read side shut down ([Handler.ShutdownRead]) AND our FIN sent (Close) — inbound
// data in FIN-WAIT-2 has no consumer. The Handler must reply RST (not silently
// ACK-and-drop, which leaves the peer waiting) and tear down the local
// connection. Regression for soypat/lneto#50, reworked to gate on the read
// shutdown so RFC half-close is preserved (see TestFinWait2_HalfClose_DataReadable).
func TestFinWait2_FullClose_RST(t *testing.T) {
	const mtu = ethernet.MaxMTU
	rng := rand.New(rand.NewSource(50))
	client, server := newHandler(t, mtu, 3), newHandler(t, mtu, 3)
	setupClientServer(t, rng, client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])

	client.ShutdownRead() // application is done reading.
	driveToFinWait2(t, client, server, buf[:])

	// Peer pipelines a request on the fully-closed connection.
	n := serverSendData(t, server, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), buf[:])
	err := client.Recv(buf[:n])
	if err != nil && !IsDroppedErr(err) {
		t.Fatal("client recv data:", err)
	}

	// Response must be RST.
	clear(buf[:])
	n, err = client.Send(buf[:])
	if err != nil {
		t.Fatal("client send response:", err)
	}
	if n < sizeHeaderTCP {
		t.Fatal("no response emitted to data in fully-closed FIN-WAIT-2")
	}
	resp, _ := NewFrame(buf[:n])
	if !resp.Segment(0).Flags.HasAny(FlagRST) {
		t.Fatalf("data after full close must elicit RST; got flags=%s", resp.Segment(0).Flags)
	}

	// Post-RST teardown: the local connection must be gone, not stuck in FIN-WAIT-2.
	if client.State() != StateClosed {
		t.Fatalf("connection not torn down after RST: state=%s (want CLOSED)", client.State())
	}
}

// TestFinWait2_HalfClose_DataReadable guards the RFC half-close model: when only
// Close() was called (write side done) but the read side is still open, data
// arriving in FIN-WAIT-2 must be ACKed and delivered to the application — never
// reset. This is the case the original #50 fix wrongly broke.
func TestFinWait2_HalfClose_DataReadable(t *testing.T) {
	const mtu = ethernet.MaxMTU
	rng := rand.New(rand.NewSource(51))
	client, server := newHandler(t, mtu, 3), newHandler(t, mtu, 3)
	setupClientServer(t, rng, client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])

	// NOTE: no ShutdownRead — app closed the write half only, still reading.
	driveToFinWait2(t, client, server, buf[:])

	data := []byte("late peer data")
	n := serverSendData(t, server, data, buf[:])
	if err := client.Recv(buf[:n]); err != nil {
		t.Fatalf("half-close: data in FIN-WAIT-2 must be accepted, not dropped: %v", err)
	}
	if client.State() != StateFinWait2 {
		t.Fatalf("state changed on half-close data: got %s want FIN-WAIT-2", client.State())
	}

	// Data must be readable by the application.
	var rd [64]byte
	rn, err := client.Read(rd[:])
	if err != nil {
		t.Fatal("client read:", err)
	}
	if string(rd[:rn]) != string(data) {
		t.Fatalf("read %q; want %q", rd[:rn], data)
	}

	// The response must never be a RST.
	clear(buf[:])
	n, err = client.Send(buf[:])
	if err != nil {
		t.Fatal("client send:", err)
	}
	if n >= sizeHeaderTCP {
		if s, _ := NewFrame(buf[:n]); s.Segment(0).Flags.HasAny(FlagRST) {
			t.Fatal("half-close reader must not RST inbound data")
		}
	}
}

// TestRetransmit_CumulativeACK_NoSpurious reproduces soypat/lneto#57.
// lneto streams 4 segments (TX queue=4); the first is "lost". A Linux-style
// remote buffers the rest out of order and dup-ACKs the hole. After 3 dup ACKs
// lneto fast-retransmits the lost segment; the remote then cumulatively ACKs
// ALL data it received. On the buggy design (snd.NXT rewound to UNA on
// retransmit) lneto treated that ACK as acknowledging unsent data, dropped it,
// and emitted spurious retransmissions of already-acked segments.
// Correct behaviour: the cumulative ACK is accepted and nothing further is sent.
//
// Note: an lneto Handler cannot act as the server here (it rejects out-of-order
// segments per errRequireSequential), so the remote's ACKs are hand-crafted from
// captured sequence numbers, using only public API / observed packets.
func TestRetransmit_CumulativeACK_NoSpurious(t *testing.T) {
	const mtu = 1500
	const maxpackets = 4 // TX packet queue size 4, per issue.
	rng := rand.New(rand.NewSource(57))
	client := newHandler(t, mtu, maxpackets)
	server := newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var pkt [mtu]byte
	establish(t, client, server, pkt[:])

	// Emit one small in-flight data segment and return it as observed on the wire.
	emit := func(payload string) Segment {
		clear(pkt[:])
		if _, err := client.Write([]byte(payload)); err != nil {
			t.Fatal("client write:", err)
		}
		n, err := client.Send(pkt[:])
		if err != nil {
			t.Fatal("client send data:", err)
		}
		if n <= sizeHeaderTCP {
			t.Fatal("expected data segment, got header-only")
		}
		f, _ := NewFrame(pkt[:n])
		return f.Segment(n - sizeHeaderTCP)
	}

	// 3 segments in flight (queue=4 leaves a slot for the retransmit). seg1 is
	// "lost"; seg2/seg3 reach the remote.
	seg1 := emit("aaaa")
	emit("bbbb")
	seg3 := emit("cccc")

	remoteSeq := seg1.ACK                    // remote's seq (sends no data) == client.rcv.NXT.
	hole := seg1.SEQ                         // snd.UNA: the lost (first unacked) segment.
	cumAck := seg3.SEQ + Value(seg3.DATALEN) // all data sent == client snd.NXT.

	wnd := client.scb.snd.WND // Unchanged: an ACK opening the window is no duplicate (RFC 5681 §2).
	recvACK := func(seqv, ackv Value) error {
		clear(pkt[:])
		f, _ := NewFrame(pkt[:])
		f.SetSourcePort(server.LocalPort())
		f.SetDestinationPort(client.LocalPort())
		f.SetSegment(Segment{SEQ: seqv, ACK: ackv, Flags: FlagACK, WND: wnd}, 5)
		return client.Recv(pkt[:sizeHeaderTCP])
	}

	// Remote dup-ACKs the hole 3 times → fast-retransmit trigger.
	for i := range 3 {
		if err := recvACK(remoteSeq, hole); err != nil {
			t.Fatalf("client.Recv dupACK #%d: %v", i+1, err)
		}
	}

	// lneto fast-retransmits the lost segment.
	clear(pkt[:])
	n, err := client.Send(pkt[:])
	if err != nil {
		t.Fatal("client send fast-retransmit:", err)
	}
	if n <= sizeHeaderTCP {
		t.Fatal("expected fast-retransmit data segment")
	}
	if rt, _ := NewFrame(pkt[:n]); rt.Segment(0).SEQ != hole {
		t.Fatalf("fast retransmit SEQ=%d; want hole=%d", rt.Segment(0).SEQ, hole)
	}

	// Remote got the retransmit and cumulatively ACKs ALL data.
	if err := recvACK(remoteSeq, cumAck); err != nil {
		t.Fatalf("cumulative ACK (covers all sent data) must be accepted, not dropped (issue #57): %v", err)
	}

	// No spurious retransmission: everything acked, nothing left to send.
	clear(pkt[:])
	n, err = client.Send(pkt[:])
	if err != nil {
		t.Fatal("client send after cumulative ACK:", err)
	}
	if n > sizeHeaderTCP {
		s, _ := NewFrame(pkt[:n])
		seg := s.Segment(n - sizeHeaderTCP)
		t.Fatalf("spurious retransmission after cumulative ACK: SEQ=%d len=%d (issue #57)", seg.SEQ, seg.DATALEN)
	}
}

// emitClientData writes payload to the client and emits it as one data packet,
// returning a copy of the wire bytes (the caller controls delivery order).
func emitClientData(t *testing.T, client *Handler, buf []byte, payload string) []byte {
	t.Helper()
	if _, err := client.Write([]byte(payload)); err != nil {
		t.Fatal("client write:", err)
	}
	clear(buf)
	n, err := client.Send(buf)
	if err != nil {
		t.Fatal("client send:", err)
	}
	if n <= sizeHeaderTCP {
		t.Fatal("expected a data segment, got header-only")
	}
	return append([]byte(nil), buf[:n]...)
}

type reassemblyViewPolicy struct {
	*recordingPolicy
	blocks [][2]Value
}

func (p *reassemblyViewPolicy) PreTx(h *Handler, outgoingOpts Frame) (Size, Value, bool) {
	v := h.Reassembly()
	p.blocks = p.blocks[:0]
	for i := range v.Len() {
		start, size := v.Block(i)
		p.blocks = append(p.blocks, [2]Value{start, Add(start, size)})
	}
	return p.recordingPolicy.PreTx(h, outgoingOpts)
}

// TestHandler_ReassemblyViewInPreTx verifies a Policy sees the held
// out-of-order range from PreTx while the duplicate ACK for the gap is built,
// and that the live view empties once the gap is filled.
func TestHandler_ReassemblyViewInPreTx(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	policy := &reassemblyViewPolicy{recordingPolicy: newRecordingPolicy()}
	server.SetPolicy(policy)
	setupClientServer(t, rand.New(rand.NewSource(99)), client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])
	pkt1 := emitClientData(t, client, buf[:], "AAAA")
	pkt2 := emitClientData(t, client, buf[:], "BBBB")
	next := server.ControlBlock().RecvNext()

	if err := server.Recv(pkt2); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Send(buf[:]); err != nil {
		t.Fatal(err)
	}
	want := [2]Value{Add(next, 4), Add(next, 8)}
	if len(policy.blocks) != 1 || policy.blocks[0] != want {
		t.Fatalf("PreTx blocks=%v, want [%v]", policy.blocks, want)
	}
	view := server.Reassembly()
	if err := server.Recv(pkt1); err != nil {
		t.Fatal(err)
	}
	if view.Len() != 0 {
		t.Fatalf("view Len=%d after gap fill, want 0", view.Len())
	}
}

// TestHandler_OutOfOrderReassembly drives the full out-of-order path: a later
// segment delivered before the gap-filling one is staged, then delivered
// contiguously once the gap arrives, without go-back-N.
func TestHandler_OutOfOrderReassembly(t *testing.T) {
	const mtu = ethernet.MaxMTU
	const maxpackets = 4
	rng := rand.New(rand.NewSource(99))
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])

	pkt1 := emitClientData(t, client, buf[:], "AAAA") // seq S, covers S..S+4.
	pkt2 := emitClientData(t, client, buf[:], "BBBB") // seq S+4, covers S+4..S+8.

	full := server.SizeInput()

	// Deliver the second segment first: accepted, buffered, not yet readable.
	if err := server.Recv(pkt2); err != nil {
		t.Fatalf("out-of-order segment must be accepted, got: %v", err)
	}
	if server.BufferedInput() != 0 {
		t.Fatalf("OOO data must not be readable yet, buffered=%d", server.BufferedInput())
	}
	// Advertised window shrinks by the held bytes so the peer cannot overrun.
	if got := server.FreeInput(); got != full-4 {
		t.Fatalf("FreeInput=%d, want %d (window reduced by held OOO bytes)", got, full-4)
	}

	// Deliver the gap-filling first segment: both become contiguous.
	if err := server.Recv(pkt1); err != nil {
		t.Fatalf("gap-filling segment: %v", err)
	}
	if server.BufferedInput() != 8 {
		t.Fatalf("buffered=%d, want 8 after gap fill", server.BufferedInput())
	}
	if got := server.FreeInput(); got != full-8 {
		t.Fatalf("FreeInput=%d, want %d after delivery", got, full-8)
	}

	var rd [16]byte
	n, err := server.Read(rd[:])
	if err != nil {
		t.Fatal("server read:", err)
	}
	if string(rd[:n]) != "AAAABBBB" {
		t.Fatalf("reassembled %q, want AAAABBBB", rd[:n])
	}
}

// TestHandler_OutOfOrderDiscarded verifies staged segments are dropped, not
// delivered, when the gap fills after the read side closed.
func TestHandler_OutOfOrderDiscarded(t *testing.T) {
	const mtu = ethernet.MaxMTU
	for _, tc := range []struct {
		name         string
		fin          bool // The gap-filling segment carries FIN.
		shutdownRead bool // ShutdownRead is called before the gap fills.
		want         string
	}{
		// Application done reading; staged data must be dropped.
		{name: "shutdown read", shutdownRead: true},
		// Data held past the peer's FIN is not delivered once the FIN fills the gap.
		// Was read after the data of the FIN, off by the octet the FIN takes in sequence space. lfuzzo found.
		{name: "FIN", fin: true, want: "AAAA"},
	} {
		client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
		setupClientServer(t, rand.New(rand.NewSource(100)), client, server)
		var buf [mtu]byte
		establish(t, client, server, buf[:])

		gap := emitClientData(t, client, buf[:], "AAAA")
		staged := emitClientData(t, client, buf[:], "BBBB")
		if tc.fin {
			frm, _ := NewFrame(gap)
			frm.SetOffsetAndFlags(5, FlagFIN|FlagACK)
			frm, _ = NewFrame(staged)
			frm.SetSeq(frm.Seq() + 1)
		}
		if err := server.Recv(staged); err != nil { // buffer out of order.
			t.Fatalf("%s: OOO segment: %v", tc.name, err)
		}
		if tc.shutdownRead {
			server.ShutdownRead()
		}
		if err := server.Recv(gap); err != nil && !IsDroppedErr(err) {
			t.Fatalf("%s: gap-filling segment: %v", tc.name, err)
		}
		var rd [16]byte
		if n, _ := server.Read(rd[:]); string(rd[:n]) != tc.want {
			t.Errorf("%s: read %q, want %q", tc.name, rd[:n], tc.want)
		} else if _, err := server.Read(rd[:]); err != io.EOF {
			t.Errorf("%s: read after the data: %v, want EOF", tc.name, err)
		} else if server.BufferedInput() != 0 {
			t.Errorf("%s: staged data held, buffered=%d", tc.name, server.BufferedInput())
		}
	}
}

// The ACK completing the handshake may carry text and FIN, as when the bare ACK
// is lost: both are processed as in ESTABLISHED (RFC 9293 §3.10.7.4).
// Were taken in sequence space but neither acknowledged nor closing the receive side.
func TestHandler_SynRcvdTextAndFIN(t *testing.T) {
	const mtu = ethernet.MaxMTU
	client, server := newHandler(t, mtu, 4), newHandler(t, mtu, 4)
	setupClientServer(t, rand.New(rand.NewSource(1)), client, server)
	var buf [mtu]byte
	for _, h := range [][2]*Handler{{client, server}, {server, client}} { // SYN and SYN-ACK.
		n, err := h[0].Send(buf[:])
		if err != nil {
			t.Fatal(err)
		} else if err = h[1].Recv(buf[:n]); err != nil {
			t.Fatal(err)
		}
	}
	pkt := emitClientData(t, client, buf[:], "DATA") // Carries the ACK of the SYN-ACK.
	frm, _ := NewFrame(pkt)
	frm.SetOffsetAndFlags(5, FlagFIN|FlagACK)
	end := frm.Seq() + 4 + 1
	if err := server.Recv(pkt); err != nil {
		t.Fatal(err)
	} else if server.State() != StateCloseWait {
		t.Errorf("server in %s, want CLOSE-WAIT", server.State())
	}
	if n, err := server.Send(buf[:]); err != nil || n == 0 || mustSegment(t, buf[:n], 0).ACK != end {
		t.Errorf("server sent %d, %v; want the ACK of the text and FIN", n, err)
	}
	var rd [16]byte
	if n, _ := server.Read(rd[:]); string(rd[:n]) != "DATA" {
		t.Errorf("read %q, want the text", rd[:n])
	} else if _, err := server.Read(rd[:]); err != io.EOF {
		t.Errorf("read after the text: %v, want EOF", err)
	}
}

// M4: in CLOSE-WAIT the local side must not send FIN until the application calls Close.
func TestHandler_CloseWaitNoAutoFIN(t *testing.T) {
	const mtu = ethernet.MaxMTU
	rng := rand.New(rand.NewSource(1))
	client, server := newHandler(t, mtu, 3), newHandler(t, mtu, 3)
	setupClientServer(t, rng, client, server)
	var buf [mtu]byte
	establish(t, client, server, buf[:])

	// Client half-closes. Server gets FIN and enters CLOSE-WAIT.
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := client.Send(buf[:])
	if err != nil || n == 0 {
		t.Fatal("client FIN send:", n, err)
	}
	if err = server.Recv(buf[:n]); err != nil {
		t.Fatal(err)
	} else if server.State() != StateCloseWait {
		t.Fatal("server not in CLOSE-WAIT:", server.State())
	}

	// Server application has not written nor closed: only an ACK may leave.
	for range 3 {
		n, err = server.Send(buf[:])
		if err != nil {
			t.Fatal(err)
		} else if n == 0 {
			continue
		}
		if flags := mustSegment(t, buf[:n], 0).Flags; flags.HasAny(FlagFIN) {
			t.Fatalf("server sent FIN in CLOSE-WAIT without Close (flags %s)", flags)
		}
		if err = client.Recv(buf[:n]); err != nil {
			t.Fatal(err)
		}
	}
	if server.State() != StateCloseWait {
		t.Fatal("server left CLOSE-WAIT without Close:", server.State())
	}

	// Late response must still reach the half-closed client.
	resp := []byte("late response")
	if _, err = server.Write(resp); err != nil {
		t.Fatal("server write in CLOSE-WAIT:", err)
	}
	n, err = server.Send(buf[:])
	if err != nil || n == 0 {
		t.Fatal("server data send:", n, err)
	}
	if err = client.Recv(buf[:n]); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(resp))
	n, _ = client.Read(got)
	if string(got[:n]) != string(resp) {
		t.Fatalf("client got %q, want %q", got[:n], resp)
	}
}

// pumpHandlers exchanges segments between a and b until both have nothing to send.
func pumpHandlers(t *testing.T, a, b *Handler, buf []byte) {
	t.Helper()
	for range 16 {
		quiet := true
		for _, pair := range [2][2]*Handler{{a, b}, {b, a}} {
			n, err := pair[0].Send(buf)
			if err != nil && err != net.ErrClosed {
				t.Fatal("pump send:", err)
			} else if n == 0 {
				continue
			}
			quiet = false
			if err = pair[1].Recv(buf[:n]); err != nil && err != net.ErrClosed {
				t.Fatal("pump recv:", err)
			}
		}
		if quiet {
			return
		}
	}
	t.Fatal("pump did not quiesce")
}

// M25: after a clean close Read drains buffered data then returns io.EOF,
// whichever side closed first. Only an abort reports net.ErrClosed.
// Once the close completes [Handler.ConnectionID] must change so stacks release
// the port registration even though the Conn stays readable.
func TestConn_ReadEOFAfterCleanClose(t *testing.T) {
	const mtu = ethernet.MaxMTU
	tests := []struct {
		name         string
		serverFirst  bool   // server (read side) closes first: active close via TIME-WAIT.
		simultaneous bool   // both sides close before exchanging FINs.
		abort        bool   // server aborts instead of closing.
		data         string // client data sent before its FIN.
		wantState    State  // server state before reading.
		wantErr      error  // read error once data is drained.
	}{
		{name: "passive close, data", data: "bye", wantState: StateClosed, wantErr: io.EOF},
		{name: "passive close, no data", wantState: StateClosed, wantErr: io.EOF},
		{name: "active close, data", serverFirst: true, data: "bye", wantState: StateTimeWait, wantErr: io.EOF},
		{name: "active close, no data", serverFirst: true, wantState: StateTimeWait, wantErr: io.EOF},
		{name: "simultaneous close", simultaneous: true, wantState: StateTimeWait, wantErr: io.EOF},
		{name: "abort", abort: true, wantState: StateClosed, wantErr: net.ErrClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rng := rand.New(rand.NewSource(2))
			conn := newConfiguredConn(t)
			server := conn.InternalHandler()
			client := newHandler(t, mtu, 3)
			setupClientServer(t, rng, client, server)
			var buf [mtu]byte
			establish(t, client, server, buf[:])
			stackID := server.ConnectionID().Load()
			handle := conn.HandleWith(nil)

			closeServer := func() {
				t.Helper()
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				pumpHandlers(t, client, server, buf[:])
			}
			if tt.abort {
				conn.Abort()
			} else if tt.simultaneous {
				// FINs cross on the wire: both sides go FIN-WAIT-1 -> CLOSING -> TIME-WAIT.
				if err := server.Close(); err != nil {
					t.Fatal(err)
				} else if err = client.Close(); err != nil {
					t.Fatal(err)
				}
				var cbuf [mtu]byte
				ns, err := server.Send(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				nc, err := client.Send(cbuf[:])
				if err != nil {
					t.Fatal(err)
				} else if err = server.Recv(cbuf[:nc]); err != nil {
					t.Fatal(err)
				} else if err = client.Recv(buf[:ns]); err != nil {
					t.Fatal(err)
				}
				pumpHandlers(t, client, server, buf[:])
			} else {
				if tt.serverFirst {
					closeServer()
				}
				if tt.data != "" {
					if _, err := client.Write([]byte(tt.data)); err != nil {
						t.Fatal(err)
					}
				}
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
				pumpHandlers(t, client, server, buf[:])
				if !tt.serverFirst {
					closeServer()
				}
			}
			if server.State() != tt.wantState {
				t.Fatalf("server state %s, want %s", server.State(), tt.wantState)
			} else if server.ConnectionID().Load() == stackID {
				t.Fatal("ConnectionID unchanged after close: stack keeps port registered")
			} else if initial, current := handle.Generation(); (current.Load() == initial) == tt.abort {
				t.Fatalf("handle generation valid=%v after close, want %v: only an abort ends what Read drains", !tt.abort, tt.abort)
			}

			got := make([]byte, 16)
			if tt.data != "" {
				d0, d1, err := server.BufferedData()
				if err != nil || string(d0)+string(d1) != tt.data {
					t.Fatalf("BufferedData: got %q+%q, %v; want %q, nil", d0, d1, err, tt.data)
				}
				if n, err := server.ReadDiscard(0); n != 0 || err != nil {
					t.Fatalf("ReadDiscard(0): got n=%d err=%v; want 0, nil", n, err)
				}
				n, err := conn.Read(got)
				if err != nil || string(got[:n]) != tt.data {
					t.Fatalf("first read: got %q, %v; want %q, nil", got[:n], err, tt.data)
				}
			}
			n, err := conn.Read(got)
			if n != 0 || err != tt.wantErr {
				t.Fatalf("read after close: got n=%d err=%v, want 0, %v", n, err, tt.wantErr)
			}
			// lneto.ReaderBuffered methods must agree with Read once drained.
			if _, _, err := server.BufferedData(); err != tt.wantErr {
				t.Errorf("BufferedData after close: err=%v, want %v", err, tt.wantErr)
			}
			if n, err := server.ReadDiscard(1); n != 0 || err != tt.wantErr {
				t.Errorf("ReadDiscard after close: got n=%d err=%v, want 0, %v", n, err, tt.wantErr)
			}
		})
	}
}

// TestHandler_ISS verifies ISS reports the initial send sequence number an
// open was given, before any segment is sent.
func TestHandler_ISS(t *testing.T) {
	client, server := newHandler(t, 1500, 4), newHandler(t, 1500, 4)
	if err := server.OpenListen(80, 100); err != nil {
		t.Fatal(err)
	}
	if err := client.OpenActive(1234, 80, 300); err != nil {
		t.Fatal(err)
	}
	if client.ISS() != 300 || server.ISS() != 100 {
		t.Fatalf("ISS client=%d server=%d, want 300 and 100", client.ISS(), server.ISS())
	}
}

// TestHandlerStreamIntegrityUnderReorder asserts byte identity of a reassembled
// stream whose segments arrive out of order: arrival order is randomised within
// each block of shuffleWindow segments, and nothing is lost or retransmitted, so
// several segments sit staged in the receive ring at once. Reordering may cost
// throughput; it may not change the bytes.
func TestHandlerStreamIntegrityUnderReorder(t *testing.T) {
	const (
		mtu           = ethernet.MaxMTU
		maxpackets    = 8
		segSize       = 100
		nsegs         = 8  // per round; 800 bytes through a 1500-byte ring
		rounds        = 40 // enough for the ring to wrap many times
		shuffleWindow = 4  // segments that may arrive in any order among themselves
	)
	rng := rand.New(rand.NewSource(3))
	drain := rand.New(rand.NewSource(4)) // Own source keeps arrival orders independent of drain choices.
	client, server := newHandler(t, mtu, maxpackets), newHandler(t, mtu, maxpackets)
	setupClientServer(t, rng, client, server)
	var rawbuf [mtu]byte
	establish(t, client, server, rawbuf[:])

	var want, got []byte
	rb := make([]byte, mtu)
	letter := byte('A')
	for round := range rounds {
		// Capture this round's segments on the wire, one segment per write.
		segs := make([][]byte, 0, nsegs)
		for range nsegs {
			payload := make([]byte, segSize)
			for j := range payload {
				payload[j] = letter
			}
			letter++
			if letter > 'Z' {
				letter = 'A'
			}
			if n, err := client.Write(payload); err != nil || n != segSize {
				t.Fatalf("round %d: client write: %d %v", round, n, err)
			}
			clear(rawbuf[:])
			n, err := client.Send(rawbuf[:])
			if err != nil {
				t.Fatalf("round %d: client send: %v", round, err)
			}
			segs = append(segs, append([]byte(nil), rawbuf[:n]...))
			want = append(want, payload...)
		}

		order := make([]int, 0, nsegs)
		for i := 0; i < nsegs; i += shuffleWindow {
			block := make([]int, 0, shuffleWindow)
			for j := i; j < min(i+shuffleWindow, nsegs); j++ {
				block = append(block, j)
			}
			rng.Shuffle(len(block), func(a, b int) { block[a], block[b] = block[b], block[a] })
			order = append(order, block...)
		}

		for _, idx := range order {
			if err := server.Recv(append([]byte(nil), segs[idx]...)); err != nil {
				t.Logf("round %d segment %d refused: %v", round, idx, err)
			}
			// Drain as an application would, keeping the ring from filling. Read and
			// zero-copy BufferedData+ReadDiscard must yield the same stream, also when
			// LinearizeInput moves the ring while segments are staged in it.
			for {
				if drain.Intn(2) == 0 {
					n, err := server.Read(rb)
					got = append(got, rb[:n]...)
					if n == 0 || err != nil {
						break
					}
					continue
				}
				if drain.Intn(2) == 0 {
					server.LinearizeInput()
				}
				d0, d1, err := server.BufferedData()
				unread := len(d0) + len(d1)
				if unread == 0 || err != nil {
					if n, rerr := server.Read(rb); n != 0 || rerr != err {
						t.Fatalf("round %d: BufferedData unread=%d err=%v, but Read=(%d,%v)", round, unread, err, n, rerr)
					}
					break
				}
				k := 1 + drain.Intn(unread)
				mark := len(got)
				got = append(append(got, d0...), d1...)[:mark+k]
				if n, err := server.ReadDiscard(k); n != k || err != nil {
					t.Fatalf("round %d: ReadDiscard(%d)=(%d,%v), want %d,nil", round, k, n, err, k)
				}
			}
			// Feed ACKs back so the sender's window keeps opening; without this
			// the test stalls on flow control instead of exercising reassembly.
			clear(rawbuf[:])
			if n, err := server.Send(rawbuf[:]); err == nil && n > 0 {
				client.Recv(rawbuf[:n])
			}
		}

		if string(got) != string(want) {
			// Report the first divergence; later rounds only add noise.
			i := 0
			for i < len(got) && i < len(want) && got[i] == want[i] {
				i++
			}
			t.Errorf("stream diverges in round %d at byte %d of %d; arrival order %v",
				round, i, len(want), order)
			lo := max(0, i-200)
			t.Errorf("got  %s", summarizeRuns(got[lo:min(len(got), i+200)]))
			t.Errorf("want %s", summarizeRuns(want[lo:min(len(want), i+200)]))
			t.FailNow()
		}
	}
	t.Logf("%d bytes intact across %d rounds of reordering (window %d)", len(got), rounds, shuffleWindow)
}

// summarizeRuns renders a byte stream as run-length pairs ("A*100 B*100") so a
// duplicated or missing segment is visible at a glance.
func summarizeRuns(b []byte) string {
	out := make([]byte, 0, 64)
	for i := 0; i < len(b); {
		j := i
		for j < len(b) && b[j] == b[i] {
			j++
		}
		out = append(out, b[i], '*')
		out = append(out, strconv.Itoa(j-i)...)
		out = append(out, ' ')
		i = j
	}
	return string(out)
}

// TestHandlerRetransmitAtPacketStart verifies a directed resend inside a queued
// packet emits that whole packet from its start, leaves snd.NXT alone, and the
// following Send continues with new data from snd.NXT.
func TestHandlerRetransmitAtPacketStart(t *testing.T) {
	var buf [ethernet.MaxMTU]byte
	client, pol := rtxSetup(t, 21, buf[:])
	seqA := rtxSendData(t, client, buf[:], "alpha")
	rtxSendData(t, client, buf[:], "bravo")
	nxt := client.ControlBlock().SendNext()
	if _, err := client.Write([]byte("charlie")); err != nil {
		t.Fatal(err)
	}

	pol.rtxFrom, pol.retransmit = seqA+2, true
	seg, payload := rtxSend(t, client, buf[:])
	if seg.SEQ != seqA || payload != "alpha" {
		t.Fatalf("resend = seq %d %q, want seq %d %q", seg.SEQ, payload, seqA, "alpha")
	}
	if got := client.ControlBlock().SendNext(); got != nxt {
		t.Fatalf("snd.NXT = %d after resend, want %d", got, nxt)
	}

	pol.retransmit = false
	seg, payload = rtxSend(t, client, buf[:])
	if seg.SEQ != nxt || payload != "charlie" {
		t.Fatalf("next segment = seq %d %q, want new data seq %d %q", seg.SEQ, payload, nxt, "charlie")
	}
}

// TestHandlerRetransmitNothingQueued verifies a directive with no unsent data
// still emits the resend, as an RTO with nothing new to send requires.
func TestHandlerRetransmitNothingQueued(t *testing.T) {
	var buf [ethernet.MaxMTU]byte
	client, pol := rtxSetup(t, 22, buf[:])
	seqA := rtxSendData(t, client, buf[:], "alpha")
	if client.bufTx.BufferedUnsent() != 0 {
		t.Fatal("test requires no unsent data")
	}
	pol.rtxFrom, pol.retransmit = seqA, true
	seg, payload := rtxSend(t, client, buf[:])
	if seg.SEQ != seqA || payload != "alpha" {
		t.Fatalf("resend = seq %d %q, want seq %d %q", seg.SEQ, payload, seqA, "alpha")
	}
}

// TestHandlerRetransmitIgnoresTxLimit verifies a resend is not held back by the
// Policy's new-data limit, while new data still is.
func TestHandlerRetransmitIgnoresTxLimit(t *testing.T) {
	var buf [ethernet.MaxMTU]byte
	client, pol := rtxSetup(t, 23, buf[:])
	seqA := rtxSendData(t, client, buf[:], "alpha")
	if _, err := client.Write([]byte("bravo")); err != nil {
		t.Fatal(err)
	}
	pol.txLimit = 0
	pol.rtxFrom, pol.retransmit = seqA, true
	seg, payload := rtxSend(t, client, buf[:])
	if seg.SEQ != seqA || payload != "alpha" {
		t.Fatalf("resend = seq %d %q, want seq %d %q", seg.SEQ, payload, seqA, "alpha")
	}
	pol.retransmit = false
	clear(buf[:])
	n, err := client.Send(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n > sizeHeaderTCP {
		t.Errorf("sent %d payload octets of new data with txLimit=0", n-sizeHeaderTCP)
	}
}

// TestHandlerRetransmitPartialPacket documents a known limitation: when the
// offered payload is smaller than the queued packet only its head is resent,
// and a later request for the tail snaps back to the head.
func TestHandlerRetransmitPartialPacket(t *testing.T) {
	var buf [ethernet.MaxMTU]byte
	client, pol := rtxSetup(t, 24, buf[:])
	seqA := rtxSendData(t, client, buf[:], "0123456789")
	nxt := client.ControlBlock().SendNext()
	small := buf[:sizeHeaderTCP+4]

	pol.rtxFrom, pol.retransmit = seqA, true
	seg, payload := rtxSend(t, client, small)
	if seg.SEQ != seqA || payload != "0123" {
		t.Fatalf("resend = seq %d %q, want seq %d %q", seg.SEQ, payload, seqA, "0123")
	}
	pol.rtxFrom = seqA + 4
	seg, payload = rtxSend(t, client, small)
	if seg.SEQ != seqA || payload != "0123" {
		t.Fatalf("tail resend = seq %d %q, want head seq %d %q", seg.SEQ, payload, seqA, "0123")
	}
	if got := client.ControlBlock().SendNext(); got != nxt {
		t.Fatalf("snd.NXT = %d, want %d", got, nxt)
	}
}

// TestHandlerWindowScaleNegotiation walks the three-way handshake with asymmetric
// buffer sizes and verifies RFC 7323 §2 end to end on the wire: the SYN and
// SYN-ACK carry the shift derived from each side's receive buffer, SYN
// windows are never scaled (and saturate rather than wrap the 16-bit field),
// and the first post-handshake segment advertises the scaled window.
func TestHandlerWindowScaleNegotiation(t *testing.T) {
	const clientBuf = 256 << 10 // shift 3: 256KiB>>3 = 32Ki fits, >>2 does not.
	const serverBuf = 1 << 20   // shift 5: 1MiB>>5 = 32Ki fits, >>4 does not.
	rng := rand.New(rand.NewSource(1))
	client, server := new(Handler), new(Handler)
	err := client.SetBuffers(make([]byte, 2048), make([]byte, clientBuf), 32)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(make([]byte, 2048), make([]byte, serverBuf), 32)
	if err != nil {
		t.Fatal(err)
	}
	setupClientServer(t, rng, client, server)

	packetBuf := make([]byte, 2048)

	// Client SYN: window-scale offer present, window field unscaled+saturated.
	n, err := client.Send(packetBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, mssOK, shift, shiftOK := synOptions(t, packetBuf[:n])
	if !mssOK {
		t.Fatal("client SYN lacks MSS option")
	}
	if !shiftOK {
		t.Fatal("client SYN lacks window-scale option")
	}
	if shift != 3 {
		t.Errorf("client SYN shift = %d, want 3 (buffer %d)", shift, clientBuf)
	}
	tfrm, _ := NewFrame(packetBuf[:n])
	if got := tfrm.WindowSize(); got != 0xFFFF {
		t.Errorf("client SYN wire window = %d, want 65535 (saturated, never scaled)", got)
	}
	if err = server.Recv(packetBuf[:n]); err != nil {
		t.Fatal(err)
	}

	// Server SYN-ACK: echoes its own shift because the SYN offered scaling.
	clear(packetBuf)
	n, err = server.Send(packetBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _, shift, shiftOK = synOptions(t, packetBuf[:n])
	if !shiftOK {
		t.Fatal("server SYN-ACK lacks window-scale option")
	}
	if shift != 5 {
		t.Errorf("server SYN-ACK shift = %d, want 5 (buffer %d)", shift, serverBuf)
	}
	tfrm, _ = NewFrame(packetBuf[:n])
	if got := tfrm.WindowSize(); got != 0xFFFF {
		t.Errorf("server SYN-ACK wire window = %d, want 65535 (saturated, never scaled)", got)
	}
	if err = client.Recv(packetBuf[:n]); err != nil {
		t.Fatal(err)
	}

	// Client handshake ACK: the first scaled window on the wire. The client
	// advertises its whole free buffer, which only fits the field when
	// right-shifted by its offered shift.
	clear(packetBuf)
	n, err = client.Send(packetBuf)
	if err != nil {
		t.Fatal(err)
	}
	tfrm, _ = NewFrame(packetBuf[:n])
	wantWire := uint16(clientBuf >> 3)
	if got := tfrm.WindowSize(); got != wantWire {
		t.Errorf("client ACK wire window = %d, want %d (%d >> 3)", got, wantWire, clientBuf)
	}
	if err = server.Recv(packetBuf[:n]); err != nil {
		t.Fatal(err)
	}
	// The server must have scaled the advertisement back up to real octets.
	if got := server.scb.snd.WND; got != Size(clientBuf) {
		t.Errorf("server snd.WND = %d, want %d (scaled back up)", got, clientBuf)
	}
}

// TestHandlerWindowScaleBigTransfer proves the negotiated scale carries real data
// past the unscaled 64KiB ceiling: with 256KiB buffers on both sides the
// server streams segments without receiving a single ACK, and must be able
// to put more than 64KiB in flight before stalling on the send window. The
// client then receives everything intact.
func TestHandlerWindowScaleBigTransfer(t *testing.T) {
	const bufSize = 256 << 10
	const payload = 200 << 10
	const mtu = 2048
	rng := rand.New(rand.NewSource(2))
	client, server := new(Handler), new(Handler)
	err := client.SetBuffers(make([]byte, mtu), make([]byte, bufSize), 32)
	if err != nil {
		t.Fatal(err)
	}
	err = server.SetBuffers(make([]byte, bufSize), make([]byte, bufSize), 256)
	if err != nil {
		t.Fatal(err)
	}
	setupClientServer(t, rng, client, server)
	packetBuf := make([]byte, mtu)
	establish(t, client, server, packetBuf)

	data := make([]byte, payload)
	rng.Read(data)
	nw, err := server.Write(data)
	if err != nil {
		t.Fatal(err)
	} else if nw != payload {
		t.Fatalf("server buffered %d of %d", nw, payload)
	}

	// Stream server→client WITHOUT delivering anything back: no ACKs, so
	// everything sent stays in flight. Past 64KiB in flight is the proof
	// that the scaled window governs the sender.
	inFlight := 0
	frames := make([][]byte, 0, payload/1024)
	for {
		clear(packetBuf)
		n, err := server.Send(packetBuf)
		if err != nil {
			t.Fatal(err)
		}
		if n <= sizeHeaderTCP {
			break // window exhausted (or nothing left to send).
		}
		tfrm, _ := NewFrame(packetBuf[:n])
		inFlight += len(tfrm.Payload())
		frames = append(frames, append([]byte(nil), packetBuf[:n]...))
		if inFlight >= payload {
			break
		}
	}
	if inFlight <= 0xFFFF {
		t.Fatalf("server stalled at %d bytes in flight; scaled window should allow more than 65535", inFlight)
	}

	// Deliver the flight; the client must reassemble the stream intact.
	for _, frm := range frames {
		if err := client.Recv(frm); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, inFlight)
	nr, err := client.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if nr != inFlight {
		t.Fatalf("client read %d of %d in-flight bytes", nr, inFlight)
	}
	if !bytes.Equal(got[:nr], data[:nr]) {
		t.Fatal("received data differs from sent data")
	}
}

// TestHandlerWindowScaleWireSafety covers the wire-conversion corners without a
// peer: no echo of the offer when the peer never gave one, and saturation
// (not wrap-around) of oversized windows for both SYN and non-SYN segments
// when scaling is off. Before window scaling existed a 128KiB receive buffer
// wrapped to a near-zero wire window on the SYN; that regression stays pinned
// here.
func TestHandlerWindowScaleWireSafety(t *testing.T) {
	h := new(Handler)
	err := h.SetBuffers(make([]byte, 2048), make([]byte, 128<<10), 32)
	if err != nil {
		t.Fatal(err)
	}
	if h.wndShiftLocal != 2 {
		// 128KiB>>1 = 65536 still overflows the field; >>2 = 32768 fits.
		t.Errorf("wndShiftLocal = %d, want 2 for 128KiB buffer", h.wndShiftLocal)
	}

	var b [16]byte
	if words := h.putSynOptions(b[:], 1460, true); words != 1 {
		t.Errorf("SYN-ACK echoed window scale without a peer offer (words=%d)", words)
	}
	if words := h.putSynOptions(b[:], 1460, false); words != 2 {
		t.Errorf("active SYN did not offer window scale (words=%d)", words)
	}

	// Scaling off: oversized windows saturate the 16-bit field.
	if got := h.wireWnd(Segment{WND: 128 << 10, Flags: FlagACK}); got != 0xFFFF {
		t.Errorf("unscaled oversized window = %d, want 65535", got)
	}
	// SYN never scales, even with a negotiated peer shift.
	h.peerOfferedWS = true
	if got := h.wireWnd(Segment{WND: 128 << 10, Flags: FlagSYN}); got != 0xFFFF {
		t.Errorf("SYN window = %d, want 65535 (saturated, unscaled)", got)
	}
	// Established segment with negotiated scaling: shifted representation.
	if got := h.wireWnd(Segment{WND: 128 << 10, Flags: FlagACK}); got != (128<<10)>>2 {
		t.Errorf("scaled window = %d, want %d", got, (128<<10)>>2)
	}
}
