package internet

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
)

// countingNode counts packets received and never sends.
type countingNode struct {
	connID   atomic.Uint32
	proto    lneto.IPProto
	port     uint16
	received int
}

func (cn *countingNode) ConnectionID() *atomic.Uint32              { return &cn.connID }
func (cn *countingNode) Protocol() uint64                          { return uint64(cn.proto) }
func (cn *countingNode) LocalPort() uint16                         { return cn.port }
func (cn *countingNode) Encapsulate([]byte, int, int) (int, error) { return 0, nil }
func (cn *countingNode) Demux([]byte, int) error {
	cn.received++
	return nil
}

// ip4Packet returns a valid packet to dst with the minimum transport header for proto and some payload.
func ip4Packet(dst [4]byte, proto lneto.IPProto, dstPort uint16) []byte {
	const ipHeader, transport = 20, 24
	pkt := make([]byte, ipHeader+transport)
	ifrm, _ := ipv4.NewFrame(pkt)
	ifrm.SetVersionAndIHL(4, ipHeader/4)
	ifrm.SetTotalLength(uint16(len(pkt)))
	ifrm.SetTTL(64)
	ifrm.SetProtocol(proto)
	*ifrm.SourceAddr() = [4]byte{192, 0, 2, 200}
	*ifrm.DestinationAddr() = dst
	ifrm.SetCRC(ifrm.CalculateHeaderCRC())
	switch proto {
	case lneto.IPProtoUDP:
		ufrm, _ := udp.NewFrame(pkt[ipHeader:])
		ufrm.SetSourcePort(1000)
		ufrm.SetDestinationPort(dstPort)
		ufrm.SetLength(transport) // Zero checksum means none.
	case lneto.IPProtoTCP:
		tfrm, _ := tcp.NewFrame(pkt[ipHeader:])
		tfrm.SetSourcePort(1000)
		tfrm.SetDestinationPort(dstPort)
		tfrm.SetOffsetAndFlags(5, tcp.FlagSYN)
		var crc lneto.CRC791
		ifrm.CRCWriteTCPPseudo(&crc)
		tfrm.SetCRC(crc.PayloadSum16(pkt[ipHeader:]))
	}
	return pkt
}

func TestRegisterBroadcast(t *testing.T) {
	const (
		bcastPort = 68 // Registered with RegisterBroadcast.
		plainPort = 69 // Registered with RegisterMACFiltered.
		freePort  = 70
		udpProto  = lneto.IPProtoUDP
		tcpProto  = lneto.IPProtoTCP
		icmpProto = lneto.IPProtoICMP
	)
	type stack struct {
		ip                 StackIPv4
		vld                lneto.Validator
		udps, tcps         StackPortsMACFiltered
		bcast, plain, icmp countingNode
	}
	var (
		ours      = [4]byte{192, 0, 2, 1}
		other     = [4]byte{192, 0, 2, 2}
		broadcast = ipv4.BroadcastAddr()
	)
	truncate := func(length int) func([]byte) []byte {
		return func(pkt []byte) []byte { return pkt[:length:length] }
	}
	headerWords := func(ihl byte) func([]byte) []byte {
		return func(pkt []byte) []byte { pkt[0] = 0x40 | ihl; return pkt }
	}
	tests := []struct {
		name      string
		dst       [4]byte
		proto     lneto.IPProto
		port      uint16
		setup     func(*stack)                // Optional, called after registration.
		mangle    func(pkt []byte) (b []byte) // Optional.
		want      bool                        // Packet reaches a node. Dropped otherwise.
		wantReply bool
	}{
		{name: "broadcast", dst: broadcast, proto: udpProto, port: bcastPort, want: true},
		{name: "unicast", dst: ours, proto: udpProto, port: bcastPort, want: true},
		{name: "unicast to other host", dst: other, proto: udpProto, port: bcastPort},
		{name: "registration ended", dst: broadcast, proto: udpProto, port: bcastPort,
			setup: func(s *stack) { s.bcast.connID.Add(1) }},
		{name: "port taken over without permission", dst: broadcast, proto: udpProto, port: bcastPort,
			setup: func(s *stack) {
				s.bcast.connID.Add(1)
				s.plain.port = bcastPort
				if err := s.udps.RegisterMACFiltered(&s.plain, nil); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "broadcast ports unset", dst: broadcast, proto: udpProto, port: bcastPort,
			setup: func(s *stack) { s.ip.SetBroadcastPorts4(nil) }},

		{name: "no permission", dst: broadcast, proto: udpProto, port: plainPort},
		{name: "no permission unicast", dst: ours, proto: udpProto, port: plainPort, want: true},
		{name: "no permission, stack accepts all broadcast", dst: broadcast, proto: udpProto, port: plainPort, want: true,
			setup: func(s *stack) { s.ip.SetAcceptBroadcast4(true) }},
		{name: "no permission, stack without address", dst: broadcast, proto: udpProto, port: plainPort, want: true,
			setup: func(s *stack) { s.ip.SetAddr4([4]byte{}) }},
		{name: "free port", dst: broadcast, proto: udpProto, port: freePort},

		{name: "tcp syn", dst: broadcast, proto: tcpProto, port: bcastPort},
		{name: "tcp syn unicast", dst: ours, proto: tcpProto, port: bcastPort, wantReply: true},
		{name: "ping", dst: broadcast, proto: icmpProto},
		{name: "ping unicast", dst: ours, proto: icmpProto, want: true},

		{name: "ip header only", dst: broadcast, proto: udpProto, port: bcastPort, mangle: truncate(20)},
		{name: "no destination port", dst: broadcast, proto: udpProto, port: bcastPort, mangle: truncate(23)},
		{name: "header length too short", dst: broadcast, proto: udpProto, port: bcastPort, mangle: headerWords(0)},
		{name: "header length past end", dst: broadcast, proto: udpProto, port: bcastPort, mangle: headerWords(15)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s stack
			s.bcast = countingNode{proto: udpProto, port: bcastPort}
			s.plain = countingNode{proto: udpProto, port: plainPort}
			s.icmp = countingNode{proto: icmpProto}
			s.udps.ResetUDP(3)
			s.tcps.ResetTCP(1)
			s.ip.Reset(&s.vld, 3)
			s.ip.SetAddr4(ours)
			s.ip.SetBroadcastPorts4(&s.udps)
			err := errors.Join(
				s.udps.RegisterBroadcast(&s.bcast, nil),
				s.udps.RegisterMACFiltered(&s.plain, nil),
				s.ip.Register4(&s.udps),
				s.ip.Register4(&s.tcps),
				s.ip.Register4(&s.icmp),
			)
			if err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(&s)
			}
			pkt := ip4Packet(tc.dst, tc.proto, tc.port)
			if tc.mangle != nil {
				pkt = tc.mangle(pkt)
			}

			err = s.ip.Demux(pkt, 0)
			if !tc.want && err != lneto.ErrPacketDrop || tc.want && err != nil {
				t.Errorf("unexpected demux result: %v", err)
			}
			if received := s.bcast.received + s.plain.received + s.icmp.received; received > 1 || (received == 1) != tc.want {
				t.Errorf("packet received %d times, want received=%v", received, tc.want)
			}
			var buf [1500]byte
			if n, err := s.ip.Encapsulate(buf[:], 0, 0); err != nil || (n > 0) != tc.wantReply {
				t.Errorf("got reply of length %d err=%v, want reply=%v", n, err, tc.wantReply)
			}
		})
	}
}

func TestRegisterBroadcast_Invalid(t *testing.T) {
	var udps StackPortsMACFiltered
	udps.ResetUDP(2)
	if err := udps.RegisterBroadcast(&countingNode{proto: lneto.IPProtoUDP, port: 68}, nil); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		node    countingNode
		mac     []byte
		wantErr error
	}{
		{name: "no port", node: countingNode{proto: lneto.IPProtoUDP}, wantErr: lneto.ErrZeroSource},
		{name: "other protocol", node: countingNode{proto: lneto.IPProtoTCP, port: 69}, wantErr: lneto.ErrInvalidConfig},
		{name: "bad hardware address", node: countingNode{proto: lneto.IPProtoUDP, port: 69}, mac: make([]byte, 5), wantErr: lneto.ErrInvalidAddr},
		{name: "port taken", node: countingNode{proto: lneto.IPProtoUDP, port: 68}, wantErr: lneto.ErrAlreadyRegistered},
	}
	for i := range tests {
		tc := &tests[i]
		if err := udps.RegisterBroadcast(&tc.node, tc.mac); err != tc.wantErr {
			t.Errorf("%s: got err %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}
