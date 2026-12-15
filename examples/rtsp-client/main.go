//go:build !tinygo && linux

// rtsp-client receives the H.264 video of a RTSP camera with lneto's network stack and writes it to standard output:
//
//	rtsp-client -i tap0 -url rtsp://192.168.1.50/stream1 | ffplay -f h264 -
package main

import (
	"context"
	csrng "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/internal/ltesto"
	"github.com/soypat/lneto/media/rtp"
	"github.com/soypat/lneto/media/rtsp"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/x/xnet"
)

const (
	dialTimeout = 5 * time.Second
	dialRetries = 2
	// answerTimeout is how long the camera has to set up media.
	answerTimeout = 10 * time.Second
	udpPort       = 5000 // Of media. Control packets arrive at the next one.
)

type flags struct {
	iface    string
	url      string
	addr     string
	udp      bool
	user     string
	pass     string
	basic    bool
	maxUnit  int
	duration time.Duration
}

func main() {
	log.SetOutput(os.Stderr) // Standard output is for video.
	var f flags
	flag.StringVar(&f.iface, "i", "tap0", "Interface to use. Either tap* or the name of an existing interface to bridge to.")
	flag.StringVar(&f.url, "url", "", "RTSP URL of the camera by IPv4 address, i.e. rtsp://192.168.1.50/stream1. Without user nor password.")
	flag.StringVar(&f.addr, "addr", "", "Static IPv4 address to use, in the interface's subnet. DHCP is used if empty.")
	flag.BoolVar(&f.udp, "udp", false, "Receive media over UDP instead of within the RTSP connection.")
	flag.StringVar(&f.user, "user", "", "User name.")
	flag.StringVar(&f.pass, "pass", "", "Password.")
	flag.BoolVar(&f.basic, "basic", false, "Allow sending the password in the clear if the camera asks so.")
	flag.IntVar(&f.maxUnit, "maxframe", 512<<10, "Largest video frame in bytes.")
	flag.DurationVar(&f.duration, "t", 0, "Stop after this long. 0 is never.")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if f.duration > 0 {
		ctx, cancel = context.WithTimeout(ctx, f.duration)
		defer cancel()
	}
	if err := run(ctx, f, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, f flags, dst io.Writer) error {
	camera, err := cameraAddr(f.url)
	if err != nil {
		return err
	}
	stack, err := openStack(f, camera.Addr())
	if err != nil {
		return err
	}

	// All the memory used for streaming follows.
	var (
		video   rtp.Conn
		format  h264
		client  rtsp.HandlerClient
		conn    rtsp.Conn
		tcpConn tcp.Conn
		state   [1024]byte
		random  [12]byte
	)
	csrng.Read(random[:])
	err = video.Configure(rtp.Config{
		Formats:   []rtp.Format{{Encoding: "H264", Depacketizer: &format}},
		Units:     [][]byte{make([]byte, f.maxUnit), make([]byte, f.maxUnit), make([]byte, f.maxUnit)},
		SSRC:      binary.LittleEndian.Uint32(random[:]),
		CNAME:     "lneto",
		Nanotime:  func() int64 { return time.Now().UnixNano() },
		RWBackoff: backoff,
	})
	if err != nil {
		return err
	}
	cfg := rtsp.Config{URL: f.url, UserAgent: "lneto", MaxMessage: 8 << 10}
	if f.user != "" {
		cfg.Credential = &password{user: f.user, pass: f.pass, allowBasic: f.basic, cnonce: hex.EncodeToString(random[4:])}
	}
	err = client.Configure(cfg, rtsp.ClientResources{Tracks: []rtsp.Track{&video}, StateBuf: state[:], NumHeaderFields: 32})
	if err != nil {
		return err
	}
	err = conn.Configure(&client, make([]byte, client.MinSendBuffer()))
	if err != nil {
		return err
	}
	err = tcpConn.Configure(tcp.ConnConfig{
		RxBuf: make([]byte, 64<<10-1), TxBuf: make([]byte, 4<<10), TxPacketQueueSize: 4, RWBackoff: backoff,
	})
	if err != nil {
		return err
	}

	mediaPort := uint16(0) // Within the RTSP connection.
	if f.udp {
		mediaPort = udpPort
	}
	if err = video.Open(mediaPort); err != nil {
		return err
	}
	localPort := binary.LittleEndian.Uint16(random[:]) | 0x8000
	err = stack.StackRetrying(backoff).DoDialTCP(ctx, &tcpConn, localPort, camera, dialTimeout, dialRetries)
	if err != nil {
		return fmt.Errorf("connecting to camera: %w", err)
	}
	tcpConn.SetDeadline(time.Now().Add(answerTimeout))
	if err = conn.Open(tcpConn.HandleWith(nil)); err != nil {
		return err
	}
	defer hangUp(&conn, &tcpConn)
	if err = conn.Wait(); err != nil {
		return fmt.Errorf("setting up media: %w", err)
	}
	if media, control, overUDP := client.RemotePorts(0); overUDP {
		err = stack.RegisterUDP4(&video, camera.Addr().As4(), media)
		if err == nil {
			err = stack.RegisterUDP4(video.Control(), camera.Addr().As4(), control)
		}
		if err != nil {
			return err
		}
	}
	if err = conn.Request(rtsp.MethodPlay); err != nil {
		return err
	} else if err = conn.Wait(); err != nil {
		return fmt.Errorf("playing media: %w", err)
	}
	tcpConn.SetDeadline(time.Time{})
	log.Printf("playing %s at %dHz, session timeout %s", video.Encoding(), video.ClockRate(), client.SessionTimeout())
	go keepAlive(ctx, &conn, client.SessionTimeout()/2)
	go func() {
		<-ctx.Done()
		video.Abort()
	}()
	go func() {
		for {
			err := conn.Recv()
			if conn.Err() != nil || err != nil && !errors.As(err, new(rtsp.StatusCode)) {
				log.Println("camera connection ended:", err)
				video.Abort()
				return
			} else if err != nil {
				log.Println("camera refused request:", err)
			}
		}
	}()
	defer func() { log.Printf("%+v", video.Stats()) }()
	for {
		unit, err := video.NextUnit()
		if err == io.EOF || err == net.ErrClosed {
			return nil
		} else if err != nil {
			return err
		}
		if _, err = dst.Write(unit.Data); err != nil {
			return err
		}
	}
}

// keepAlive has the camera not end the session for lack of requests.
func keepAlive(ctx context.Context, conn *rtsp.Conn, period time.Duration) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if conn.Request(rtsp.MethodOptions) == net.ErrClosed {
				return
			}
		}
	}
}

// hangUp ends the session, lest the camera keeps streaming, and gives the stack time to send it.
func hangUp(conn *rtsp.Conn, tcpConn *tcp.Conn) {
	tcpConn.SetDeadline(time.Now().Add(time.Second))
	if err := conn.Close(); err != nil && err != net.ErrClosed {
		log.Println("closing:", err)
	}
	for range 100 {
		if tcpConn.BufferedUnsent() == 0 && !tcpConn.State().TxDataOpen() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// cameraAddr returns the address to connect to.
func cameraAddr(rawURL string) (netip.AddrPort, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.Is4() {
		return netip.AddrPort{}, fmt.Errorf("want URL with IPv4 address, got %q", rawURL)
	}
	port := uint16(554)
	if u.Port() != "" {
		addrPort, err := netip.ParseAddrPort(u.Host)
		if err != nil {
			return netip.AddrPort{}, err
		}
		port = addrPort.Port()
	}
	return netip.AddrPortFrom(addr, port), nil
}

// openStack returns a running stack which can reach the camera.
func openStack(f flags, camera netip.Addr) (*xnet.StackAsync, error) {
	iface, err := openInterface(f.iface)
	if err != nil {
		return nil, err
	}
	hw, err := iface.HardwareAddress6()
	if err != nil {
		return nil, err
	}
	mtu, err := iface.MTU()
	if err != nil {
		return nil, err
	}
	stack := new(xnet.StackAsync)
	err = stack.Reset(xnet.StackConfig{
		Hostname:          "lneto-rtsp",
		RandSeed:          time.Now().UnixNano(),
		Entropy:           csrng.Read,
		HardwareAddress:   hw,
		MTU:               uint16(mtu),
		MaxActiveTCPPorts: 1,
		MaxActiveUDPPorts: 2,
	})
	if err != nil {
		return nil, err
	}
	go loop(iface, stack)

	rstack := stack.StackRetrying(backoff)
	nextHop := camera
	if f.addr != "" {
		addr, err := netip.ParseAddr(f.addr)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("invalid IPv4 address %q", f.addr)
		}
		if err = stack.SetAddr4(addr.As4()); err != nil {
			return nil, err
		}
	} else {
		results, err := rstack.DoDHCPv4([4]byte{}, dialTimeout, dialRetries)
		if err != nil {
			return nil, fmt.Errorf("DHCP: %w", err)
		} else if err = stack.AssimilateDHCPResults(results); err != nil {
			return nil, err
		}
		log.Println("assigned", netip.AddrFrom4(results.AssignedAddr4))
		if !results.Subnet.Contains(camera) {
			nextHop = results.Router
		}
	}
	hw, err = rstack.DoResolveHardwareAddress6(nextHop, dialTimeout, dialRetries)
	if err != nil {
		return nil, fmt.Errorf("resolving hardware address of %s: %w", nextHop, err)
	}
	stack.SetGatewayHardwareAddr(hw)
	return stack, nil
}

func openInterface(name string) (ltesto.Interface, error) {
	if strings.HasPrefix(name, "tap") {
		return internal.NewTap(name, netip.MustParsePrefix("192.168.1.1/24"))
	}
	bridge, err := internal.NewBridge(name)
	if err != nil {
		return nil, err
	}
	return bridge, bridge.SetReadTimeout(5 * time.Millisecond)
}

// loop exchanges frames between the interface and stack.
func loop(iface ltesto.Interface, stack *xnet.StackAsync) {
	const pollTime = time.Millisecond
	poller, canPoll := iface.(interface {
		Poll(time.Duration) (bool, error)
	})
	buf := make([]byte, math.MaxUint16) // Interfaces may aggregate packets.
	for {
		n, err := stack.EgressEthernet(buf)
		if err != nil {
			log.Println("egress:", err)
		} else if n > 0 {
			if _, err = iface.Write(buf[:n]); err != nil {
				log.Fatal("writing to interface:", err)
			}
		}
		if canPoll {
			ready, err := poller.Poll(pollTime)
			if err != nil && !errors.Is(err, syscall.EINTR) {
				log.Fatal("polling interface:", err)
			} else if !ready {
				continue
			}
		}
		n, err = iface.Read(buf)
		if err != nil {
			log.Fatal("reading from interface:", err)
		} else if n > 0 {
			stack.IngressEthernet(buf[:n]) // Errors are of packets not for us.
		}
	}
}

func backoff(consecutiveBackoffs uint) time.Duration {
	return min(50*time.Microsecond<<min(consecutiveBackoffs, 10), 5*time.Millisecond)
}
