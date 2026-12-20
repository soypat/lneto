package dhcpv4

import (
	"bytes"
	"testing"

	"github.com/soypat/lneto/ipv4"
)

func TestInitialClientRequestAddressFields(t *testing.T) {
	serverAddr := [4]byte{192, 0, 2, 1}
	clientAddr := [4]byte{192, 0, 2, 2}
	requestedAddr := [4]byte{198, 51, 100, 99}
	var client Client
	if err := client.BeginRequest(123, RequestConfig{
		RequestedAddr:      requestedAddr,
		ClientHardwareAddr: [6]byte{1, 2, 3, 4, 5, 6},
	}); err != nil {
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
	for i := range buf {
		buf[i] = 0xa5
	}
	check := func(message MessageType) int {
		t.Helper()
		n, err := client.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("encapsulate %s: n=%d, err=%v", message, n, err)
		}
		frame, err := NewFrame(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if got := client.getMessageType(frame); got != message {
			t.Fatalf("message = %v, want %v", got, message)
		}
		if got := *frame.CIAddr(); got != ([4]byte{}) {
			t.Errorf("%s ciaddr = %v, want zero", message, got)
		}
		if got := *frame.YIAddr(); got != ([4]byte{}) {
			t.Errorf("%s yiaddr = %v, want zero", message, got)
		}
		if got := *frame.SIAddr(); got != ([4]byte{}) {
			t.Errorf("%s siaddr = %v, want zero", message, got)
		}
		if got := frame.Flags(); got != FlagBroadcast {
			t.Errorf("%s flags = %#04x, want %#04x", message, got, FlagBroadcast)
		}
		if message == MsgDiscover || message == MsgRequest {
			var requested, serverID []byte
			err := frame.ForEachOption(func(_ int, opt OptNum, data []byte) error {
				switch opt {
				case OptRequestedIPaddress:
					requested = data
				case OptServerIdentification:
					serverID = data
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			wantRequested, wantServer := requestedAddr[:], []byte(nil)
			if message == MsgRequest {
				wantRequested, wantServer = clientAddr[:], serverAddr[:]
			}
			if !bytes.Equal(requested, wantRequested) || !bytes.Equal(serverID, wantServer) {
				t.Errorf("request options: requested=%v server=%v", requested, serverID)
			}
		}
		return n
	}
	n := check(MsgDiscover)
	if err := server.Demux(buf[:n], 0); err != nil {
		t.Fatal(err)
	}
	n, err := server.Encapsulate(buf[:], -1, 0)
	if err != nil || n == 0 {
		t.Fatalf("encapsulate offer: n=%d, err=%v", n, err)
	}
	frame, err := NewFrame(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if got := *frame.YIAddr(); got != clientAddr {
		t.Fatalf("offered address = %v, want %v", got, clientAddr)
	}
	*frame.SIAddr() = [4]byte{192, 0, 2, 9}
	if err := client.Demux(buf[:n], 0); err != nil {
		t.Fatal(err)
	}
	n = check(MsgRequest)
	if err := server.Demux(buf[:n], 0); err != nil {
		t.Fatal(err)
	}
	n, err = server.Encapsulate(buf[:], -1, 0)
	if err != nil || n == 0 {
		t.Fatalf("encapsulate ack: n=%d, err=%v", n, err)
	}
	if err := client.Demux(buf[:n], 0); err != nil {
		t.Fatal(err)
	}
	if got := client.State(); got != StateBound {
		t.Errorf("client state = %v, want %v", got, StateBound)
	}
	if got, ok := client.AssignedAddr(); !ok || got != clientAddr {
		t.Errorf("assigned address = %v, valid=%v; want %v", got, ok, clientAddr)
	}
}
