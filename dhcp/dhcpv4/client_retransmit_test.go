package dhcpv4

import (
	"testing"

	"github.com/soypat/lneto/ipv4"
)

func TestClientRetransmit(t *testing.T) {
	serverAddr := [4]byte{192, 0, 2, 1}
	var client Client
	if err := client.BeginRequest(321, RequestConfig{ClientHardwareAddr: [6]byte{1, 2, 3, 4, 5, 6}}); err != nil {
		t.Fatal(err)
	}
	var server Server
	if err := server.Configure(ServerConfig{
		ServerAddr: serverAddr,
		Subnet:     ipv4.PrefixFrom(serverAddr, 24),
	}); err != nil {
		t.Fatal(err)
	}
	var buf [1024]byte
	send := func(want MessageType) int {
		t.Helper()
		n, err := client.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("encapsulate %s: n=%d, err=%v", want, n, err)
		}
		frame, _ := NewFrame(buf[:n])
		if got := client.getMessageType(frame); got != want {
			t.Fatalf("message = %v, want %v", got, want)
		}
		if frame.XID() != 321 {
			t.Fatalf("%s xid = %d, want 321", want, frame.XID())
		}
		return n
	}
	silent := func() {
		t.Helper()
		if n, err := client.Encapsulate(buf[:], -1, 0); n != 0 || err != nil {
			t.Fatalf("encapsulate without retransmit: n=%d, err=%v", n, err)
		}
	}
	reply := func(n int) {
		t.Helper()
		if err := server.Demux(buf[:n], 0); err != nil {
			t.Fatal(err)
		}
		n, err := server.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("server encapsulate: n=%d, err=%v", n, err)
		}
		if err := client.Demux(buf[:n], 0); err != nil {
			t.Fatal(err)
		}
	}

	send(MsgDiscover)
	silent()
	client.Retransmit()
	n := send(MsgDiscover)
	if got := client.State(); got != StateSelecting {
		t.Fatalf("state after discover = %v", got)
	}
	reply(n)

	n = send(MsgRequest)
	silent()
	client.Retransmit()
	send(MsgRequest)
	silent()
	if got := client.State(); got != StateRequesting {
		t.Fatalf("state after request = %v", got)
	}
	// The ACK may answer the first request.
	reply(n)
	if got := client.State(); got != StateBound {
		t.Fatalf("state = %v, want %v", got, StateBound)
	}
	client.Retransmit()
	silent()
}
