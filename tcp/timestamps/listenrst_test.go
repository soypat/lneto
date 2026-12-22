package timestamps

import (
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/tcp"
)

// TestListenRSTResetsPolicy verifies a peer that offered timestamps and was reset in
// SYN-RECEIVED leaves no negotiation behind: a later peer without the option connects.
func TestListenRSTResetsPolicy(t *testing.T) {
	var now int64
	server := newHandler(t)
	server.SetPolicy(newPolicy(t, &now, false, nil))
	if err := server.OpenListen(80, 100); err != nil {
		t.Fatal(err)
	}
	a, b := newHandler(t), newHandler(t)
	a.SetPolicy(newPolicy(t, &now, false, nil))
	if err := a.OpenActive(1001, 80, 300); err != nil {
		t.Fatal(err)
	}
	if err := server.Recv(send(t, a)); err != nil {
		t.Fatal(err)
	}
	synack := send(t, server)
	rst := frameFor(t, a, server, tcp.Segment{SEQ: segmentOf(t, synack).ACK, Flags: tcp.FlagRST}, nil, nil)
	if err := server.Recv(rst); err != lneto.ErrPacketDrop {
		t.Fatal("RST:", err)
	}
	if err := b.OpenActive(2002, 80, 700); err != nil {
		t.Fatal(err)
	}
	if err := server.Recv(send(t, b)); err != nil {
		t.Fatal("SYN:", err)
	}
	synack = send(t, server)
	if _, _, ok := timestampOf(t, synack); ok {
		t.Error("SYN|ACK carries timestamps the peer never offered (RFC 7323 §3.2)")
	}
	if err := b.Recv(synack); err != nil {
		t.Fatal(err)
	}
	if err := server.Recv(send(t, b)); err != nil || server.State() != tcp.StateEstablished {
		t.Fatalf("handshake without timestamps: err=%v state=%s", err, server.State())
	}
}
