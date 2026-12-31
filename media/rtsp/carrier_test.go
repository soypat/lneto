package rtsp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/media/rtp"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/udp"
	"github.com/soypat/lneto/x/xnet"
)

// textFormat is a payload format invented for tests: packets carry text to append to the unit.
type textFormat struct{}

func (textFormat) Open(*rtp.Params) error { return nil }
func (textFormat) Depacketize(dst []byte, n int, pkt *rtp.Packet) (int, bool, error) {
	if len(pkt.Payload) > len(dst)-n {
		return 0, false, lneto.ErrBufferFull
	}
	return n + copy(dst[n:], pkt.Payload), pkt.Marker, nil
}

// mediaPacket is a RTP packet, or RTCP if control.
type mediaPacket struct {
	raw     []byte
	control bool
}

func textPacket(seq uint16, timestamp uint32, text string, marker bool) mediaPacket {
	raw := make([]byte, rtp.SizeHeader+len(text))
	frm, _ := rtp.NewFrame(raw)
	frm.SetVersionFlags(rtp.Version, false, false, 0)
	frm.SetMarkerPayloadType(marker, 96)
	frm.SetSequenceNumber(seq)
	frm.SetTimestamp(timestamp)
	frm.SetSSRC(0x01020304)
	copy(raw[rtp.SizeHeader:], text)
	return mediaPacket{raw: raw}
}

// TestCarriers has the same packets reach a track by every way they can. The track should not be able to tell.
func TestCarriers(t *testing.T) {
	large := strings.Repeat("large", 100)
	packets := []mediaPacket{
		textPacket(1, 10, "a", false),
		textPacket(2, 10, "b", true),
		textPacket(4, 20, "d", false), // 3 is lost.
		textPacket(4, 20, "d", false),
		textPacket(5, 20, "e", true),
		{control: true, raw: append([]byte{0x80, byte(rtp.ControlSenderReport), 0, 6, 1, 2, 3, 4}, make([]byte, 20)...)},
		textPacket(6, 30, large, false),
		textPacket(7, 30, large, false),
		textPacket(8, 30, large, true),
		textPacket(9, 40, "f", false),
		{control: true, raw: []byte{0x81, byte(rtp.ControlBye), 0, 1, 1, 2, 3, 4}},
	}
	want := []string{"10:ab", "20:de?", "30:" + large + large + large, "40:f"}
	for _, test := range []struct {
		name    string
		port    uint16 // Of media, 0 within RTSP.
		connect func(video *rtp.Conn, packets []mediaPacket) (*route, error)
	}{
		{name: "none", connect: connectNone},
		{name: "interleaved", connect: connectInterleaved},
		{name: "interleaved over tcp", connect: connectStacks},
		{name: "udp", port: 5000, connect: connectStacks},
		{name: "interleaved over net", connect: connectGo},
	} {
		t.Run(test.name, func(t *testing.T) {
			if runtime.Compiler == "tinygo" && test.name == "interleaved over net" {
				t.Skip("tinygo's net has no connections of the host's")
			}
			var video rtp.Conn
			var way *route
			waits := 0
			cfg := rtp.Config{
				Formats: []rtp.Format{{Encoding: "text", Depacketizer: textFormat{}}},
				SSRC:    99,
				CNAME:   "lneto",
				RWBackoff: func(uint) time.Duration {
					waits++
					if err := way.advance(); err != nil || waits > 1000 {
						t.Errorf("after waiting %d times: %v", waits, err)
						video.Abort()
					}
					return lneto.BackoffFlagNop
				},
			}
			for range len(want) + 1 {
				cfg.Units = append(cfg.Units, make([]byte, 2048))
			}
			err := video.Configure(cfg)
			if err == nil {
				err = video.Open(test.port)
			}
			if err == nil {
				way, err = test.connect(&video, packets)
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for {
				unit, err := video.NextUnit()
				if err == io.EOF {
					break
				} else if err != nil {
					t.Fatal(err)
				}
				text := fmt.Sprintf("%d:%s", unit.Timestamp, unit.Data)
				if unit.Damaged {
					text += "?"
				}
				got = append(got, text)
			}
			if !slices.Equal(got, want) {
				t.Errorf("want %q, got %q", want, got)
			}
			for i := 0; i < 10 && len(way.reports) == 0; i++ {
				if err := way.advance(); err != nil {
					t.Fatal(err)
				}
			}
			if len(way.reports) != 1 {
				t.Fatalf("want one report, got %d", len(way.reports))
			}
			report, _, err := rtp.NextControl(way.reports[0])
			if err != nil || report.Type() != rtp.ControlReceiverReport || report.Count() != 1 {
				t.Fatalf("bad report %x: %v", way.reports[0], err)
			} else if block := report.ReportBlock(0); block.HighestSeq != 5 || block.SSRC != 0x01020304 {
				t.Errorf("bad report %+v", block)
			}
		})
	}
}

// route takes packets between the track and camera.
type route struct {
	advance func() error // Delivers what is available.
	reports [][]byte     // Control packets the camera received.
}

const textMedia = "m=video 0 RTP/AVP 96\r\na=rtpmap:96 text/90000\r\na=control:track1\r\n"

func connectNone(video *rtp.Conn, packets []mediaPacket) (*route, error) {
	_, err := video.Offer([]byte(textMedia))
	way := new(route)
	control := video.Control()
	way.advance = func() error {
		if len(packets) == 0 {
			return errors.New("out of packets")
		}
		node := lneto.StackNode(video)
		if packets[0].control {
			node = control
		}
		err := node.Demux(packets[0].raw, 0)
		packets = packets[1:]
		if err == lneto.ErrPacketDrop {
			err = nil
		}
		var buf [128]byte
		if n, _ := control.Encapsulate(buf[:], -1, 0); n > 0 {
			way.reports = append(way.reports, buf[:n])
		}
		return err
	}
	return way, err
}

// interleave appends packets as a camera sends them within RTSP on channels 0 and 1.
func interleave(dst []byte, packets []mediaPacket) []byte {
	for _, pkt := range packets {
		var hdr [SizeInterleaved]byte
		channel := uint8(0)
		if pkt.control {
			channel = 1
		}
		PutInterleaved(hdr[:], channel, uint16(len(pkt.raw)))
		dst = append(append(dst, hdr[:]...), pkt.raw...)
	}
	return dst
}

// takeReports moves interleaved packets on the control channel from the camera to the route.
func (way *route) takeReports(cam *camera) {
	for _, pkt := range cam.packets {
		if report, ok := strings.CutPrefix(pkt, "1:"); ok {
			way.reports = append(way.reports, []byte(report))
		}
	}
	cam.packets = nil
}

func connectInterleaved(video *rtp.Conn, packets []mediaPacket) (*route, error) {
	var h HandlerClient
	cam := camera{sdp: testSession + textMedia}
	err := openClient(&h, &cam, testConfig(), video)
	if err == nil {
		err = cam.converse(&h, 1<<16)
	}
	if err == nil {
		err = h.Request(MethodPlay)
	}
	way := new(route)
	way.advance = func() error {
		cam.out = interleave(cam.out, packets)
		packets = nil
		err := cam.converse(&h, 1<<16)
		way.takeReports(&cam)
		return err
	}
	return way, err
}

// recvStream has the camera handle the messages and packets b starts with and returns what is left of it.
func (cam *camera) recvStream(b []byte) []byte {
	for len(b) > 0 {
		n := bytes.Index(b, []byte("\r\n\r\n")) + 4
		if b[0] == '$' {
			_, _, n, _ = NextInterleaved(b)
		}
		if n < 4 || n > len(b) {
			break
		}
		cam.recv(b[:n])
		b = b[n:]
	}
	return b
}

// connectGo has the camera at the other end of a TCP connection of the operating system's.
func connectGo(video *rtp.Conn, packets []mediaPacket) (*route, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	reports := make(chan []byte, len(packets))
	go func() {
		server, err := ln.Accept()
		if err != nil {
			return
		}
		defer server.Close()
		cam := camera{sdp: testSession + textMedia}
		var buf [1024]byte
		var received []byte
		for {
			n, err := server.Read(buf[:])
			if err != nil {
				return // The client gave up or is done.
			}
			received = cam.recvStream(append(received, buf[:n]...))
			if cam.err != nil {
				fmt.Println(cam.err)
				return
			}
			if len(cam.requests) > 0 && strings.HasPrefix(cam.requests[len(cam.requests)-1], "PLAY") {
				cam.out = interleave(cam.out, packets)
				cam.requests = nil
			}
			server.Write(cam.out)
			cam.out = nil
			way := new(route)
			way.takeReports(&cam)
			for _, report := range way.reports {
				reports <- report
			}
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	var h HandlerClient
	var conn Conn
	var tr xnet.TransportGo
	err = errors.Join(
		client.SetDeadline(time.Now().Add(10*time.Second)),
		tr.Reset(client, make([]byte, testConfig().MaxMessage)),
		h.Configure(testConfig(), ClientResources{Tracks: []Track{video}, StateBuf: make([]byte, 256), NumHeaderFields: 16}),
		conn.Configure(&h, make([]byte, h.MinSendBuffer())),
		conn.Open(&tr),
		conn.Wait(),
		conn.Request(MethodPlay),
		conn.Wait(),
	)
	if err != nil {
		return nil, err
	}
	way := new(route)
	toCome := len(packets)
	way.advance = func() error {
		if toCome > 0 {
			toCome--
			return conn.Recv()
		}
		select {
		case report := <-reports:
			way.reports = append(way.reports, report)
			return conn.Close()
		case <-time.After(10 * time.Second):
			return errors.New("no report")
		}
	}
	return way, nil
}

// network is a client's stack and that of a camera, joined.
type network struct {
	client, server xnet.StackAsync
	buf            [ethernet.MaxMTU + ethernet.MaxOverheadSize]byte
	cam            camera
	signal         tcp.Conn // Camera's.
	media, control udp.Conn // Camera's.
	received       []byte   // By signal, yet to be handled.
	packets        []mediaPacket
	err            error
}

// exchange has both stacks send a frame and the camera handle what it got.
func (nw *network) exchange() {
	for _, way := range [2][2]*xnet.StackAsync{{&nw.client, &nw.server}, {&nw.server, &nw.client}} {
		n, err := way[0].EgressEthernet(nw.buf[:])
		if err == nil && n > 0 {
			err = way[1].IngressEthernet(nw.buf[:n])
			if err == lneto.ErrPacketDrop {
				err = nil // Late media.
			}
		}
		nw.fail(err)
	}
	if nw.signal.BufferedInput() > 0 {
		n, err := nw.signal.Read(nw.buf[:])
		nw.fail(err)
		nw.received = append(nw.received, nw.buf[:n]...)
	}
	nw.received = nw.cam.recvStream(nw.received)
	if n := min(nw.signal.FreeOutput(), len(nw.cam.out)); n > 0 {
		_, err := nw.signal.Write(nw.cam.out[:n])
		nw.fail(err)
		nw.cam.out = nw.cam.out[n:]
	}
	nw.fail(nw.cam.err)
}

func (nw *network) fail(err error) {
	if nw.err == nil {
		nw.err = err
	}
}

func (nw *network) open() error {
	clientAddr, serverAddr := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 7}
	for i, stack := range []*xnet.StackAsync{&nw.client, &nw.server} {
		addr := [][4]byte{clientAddr, serverAddr}[i]
		err := stack.Reset(xnet.StackConfig{
			Hostname: "rtsp", RandSeed: int64(i) + 1, StaticAddress4: addr, HardwareAddress: [6]byte{0xbe, 0xef, 0, 0, 0, addr[3]},
			MTU: ethernet.MaxMTU, MaxActiveTCPPorts: 1, MaxActiveUDPPorts: 2,
		})
		if err != nil {
			return err
		}
	}
	nw.client.SetGatewayHardwareAddr(nw.server.HardwareAddr())
	nw.server.SetGatewayHardwareAddr(nw.client.HardwareAddr())
	never := func(uint) time.Duration { panic("camera should not wait") }
	err := nw.signal.Configure(tcp.ConnConfig{RxBuf: make([]byte, 2048), TxBuf: make([]byte, 2048), TxPacketQueueSize: 4, RWBackoff: never})
	if err == nil {
		err = nw.server.ListenTCP4(&nw.signal, 554)
	}
	for i, conn := range []*udp.Conn{&nw.media, &nw.control} {
		if err == nil {
			err = conn.Configure(udp.ConnConfig{RxBuf: make([]byte, 4096), TxBuf: make([]byte, 4096), RxQueueSize: 16, TxQueueSize: 16, RWBackoff: never, MTU: ethernet.MaxMTU})
		}
		if err == nil {
			err = nw.server.DialUDP4(conn, 7000+uint16(i), clientAddr, 5000+uint16(i))
		}
	}
	return err
}

func connectStacks(video *rtp.Conn, packets []mediaPacket) (*route, error) {
	nw := network{cam: camera{sdp: testSession + textMedia}}
	if err := nw.open(); err != nil {
		return nil, err
	}
	serverAddr := nw.server.Addr4()
	var signal tcp.Conn
	err := signal.Configure(tcp.ConnConfig{
		RxBuf: make([]byte, testConfig().MaxMessage), TxBuf: make([]byte, 2048), TxPacketQueueSize: 4,
		RWBackoff: func(retries uint) time.Duration {
			nw.exchange()
			if nw.err != nil || retries > 1000 {
				signal.Abort()
			}
			return lneto.BackoffFlagNop
		},
	})
	if err == nil {
		err = nw.client.DialTCP4(&signal, 1234, serverAddr, 554)
	}
	for i := 0; i < 10 && signal.State() != tcp.StateEstablished; i++ {
		nw.exchange()
	}
	var h HandlerClient
	var conn Conn
	if err == nil {
		err = h.Configure(testConfig(), ClientResources{Tracks: []Track{video}, StateBuf: make([]byte, 256), NumHeaderFields: 16})
	}
	if err == nil {
		err = conn.Configure(&h, make([]byte, h.MinSendBuffer()))
	}
	if err == nil {
		err = conn.Open(signal.HandleWith(nil))
	}
	if err == nil {
		err = conn.Wait()
	}
	way := new(route)
	media, control, overUDP := h.RemotePorts(0)
	if overUDP && err == nil {
		err = errors.Join(
			nw.client.RegisterUDP4(video, serverAddr, media),
			nw.client.RegisterUDP4(video.Control(), serverAddr, control),
		)
	}
	if err == nil {
		err = conn.Request(MethodPlay)
	}
	if err == nil {
		err = conn.Wait()
	}
	if err != nil {
		return nil, errors.Join(err, nw.err)
	}
	if !overUDP {
		nw.cam.out = interleave(nw.cam.out, packets)
		way.advance = func() error {
			err := conn.Recv()
			nw.exchange()
			way.takeReports(&nw.cam)
			return errors.Join(err, nw.err)
		}
		return way, nil
	}
	way.advance = func() error {
		if len(packets) > 0 {
			node := &nw.media
			if packets[0].control {
				node = &nw.control
			}
			_, err := node.Write(packets[0].raw)
			nw.fail(err)
			packets = packets[1:]
		}
		nw.exchange() // Every packet before the next, since control is sent by another node.
		if nw.control.BufferedInputQueue() > 0 {
			buf := make([]byte, 128)
			n, err := nw.control.Read(buf)
			nw.fail(err)
			way.reports = append(way.reports, buf[:n])
		}
		return nw.err
	}
	return way, nil
}
