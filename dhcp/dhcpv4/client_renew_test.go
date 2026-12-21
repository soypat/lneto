package dhcpv4

import (
	"testing"

	"github.com/soypat/lneto/ipv4"
)

func TestClientRenew(t *testing.T) {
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
	exchange := func() {
		t.Helper()
		n, err := client.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("client encapsulate: n=%d, err=%v", n, err)
		}
		if err := server.Demux(buf[:n], 0); err != nil {
			t.Fatal("server demux:", err)
		}
		n, err = server.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("server encapsulate: n=%d, err=%v", n, err)
		}
		if err := client.Demux(buf[:n], 0); err != nil {
			t.Fatal("client demux:", err)
		}
	}
	exchange() // DISCOVER, OFFER.
	exchange() // REQUEST, ACK.
	addr, _ := client.AssignedAddr()
	if client.State() != StateBound {
		t.Fatalf("state = %v, want bound", client.State())
	}

	for _, rebind := range []bool{false, true} {
		var err error
		if rebind {
			err = client.BeginRebind(78)
		} else {
			err = client.BeginRenew(77)
		}
		if err != nil {
			t.Fatal(err)
		}
		n, err := client.Encapsulate(buf[:], -1, 0)
		if err != nil || n == 0 {
			t.Fatalf("encapsulate: n=%d, err=%v", n, err)
		}
		frame, _ := NewFrame(buf[:n])
		if got := client.getMessageType(frame); got != MsgRequest {
			t.Fatalf("message = %v, want request", got)
		}
		if *frame.CIAddr() != addr {
			t.Fatalf("ciaddr = %v, want %v", *frame.CIAddr(), addr)
		}
		if frame.Flags()&FlagBroadcast != 0 {
			t.Fatal("broadcast flag set with an address")
		}
		frame.ForEachOption(func(_ int, opt OptNum, _ []byte) error {
			if opt == OptServerIdentification || opt == OptRequestedIPaddress {
				t.Errorf("option %v in a renewing or rebinding request", opt)
			}
			return nil
		})
		if n, err := client.Encapsulate(buf[:], -1, 0); n != 0 || err != nil {
			t.Fatalf("second encapsulate: n=%d, err=%v", n, err)
		}
		client.Retransmit()
		exchange()
		if client.State() != StateBound {
			t.Fatalf("rebind=%v: state = %v, want bound", rebind, client.State())
		}
	}

	// A NAK while renewing drops the lease.
	if err := client.BeginRenew(79); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Encapsulate(buf[:], -1, 0); n == 0 || err != nil {
		t.Fatalf("encapsulate: n=%d, err=%v", n, err)
	}
	frame, _ := NewFrame(buf[:])
	frame.ClearHeader()
	frame.SetOp(OpReply)
	frame.SetXID(79)
	frame.SetMagicCookie(MagicCookie)
	opts := frame.OptionsPayload()
	nopt, _ := EncodeOption(opts, OptMessageType, byte(MsgNack))
	opts[nopt] = byte(OptEnd)
	if err := client.Demux(buf[:OptionsOffset+nopt+1], 0); err != nil {
		t.Fatal(err)
	}
	if client.State() != StateInit {
		t.Fatalf("state after NAK = %v, want init", client.State())
	}
	if _, ok := client.AssignedAddr(); ok {
		t.Fatal("address kept after NAK")
	}
}
