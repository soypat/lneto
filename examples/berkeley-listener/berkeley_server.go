//go:build !tinygo && linux

package main

import (
	"bytes"
	"context"
	csrng "crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/internal/ltesto"
	"github.com/soypat/lneto/internet/pcap"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/x/xnet"
)

const pollTime = 5 * time.Millisecond

var softRand = time.Now().Unix()

var mockStack = new(xnet.StackAsync)

const indexhtml = "<html><body><h1>Berkeley Stack HTTP Server</h1></body></html>"

func main() {
	if err := run(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func run() error {
	var (
		flagInterface  = "tap0"
		flagUseHTTP    = false
		flagNoPcap     = false
		flagPort       = 8080
		flagPoolSize   = 16
		flagMockClient = false
	)
	flag.StringVar(&flagInterface, "i", flagInterface, "Interface to use. Either tap* or the name of an existing interface to bridge to.")
	flag.BoolVar(&flagUseHTTP, "ihttp", flagUseHTTP, "Use HTTP tap interface.")
	flag.BoolVar(&flagNoPcap, "nopcap", flagNoPcap, "Disable pcap logging.")
	flag.IntVar(&flagPort, "port", flagPort, "Port to listen on.")
	flag.IntVar(&flagPoolSize, "pool", flagPoolSize, "TCP pool size for Berkeley listener.")
	flag.BoolVar(&flagMockClient, "mockclient", flagMockClient, "Run an in-memory mock client that issues a single HTTP request to the berkeley listener")
	flag.Parse()

	fmt.Println("softrand", softRand)

	var iface ltesto.Interface
	if flagUseHTTP {
		iface = ltesto.NewHTTPTapClient("http://127.0.0.1:7070")
	} else {
		if strings.HasPrefix(flagInterface, "tap") {
			tap, err := internal.NewTap(flagInterface, netip.MustParsePrefix("192.168.1.1/24"))
			if err != nil {
				return err
			}
			iface = tap
		} else {
			bridge, err := internal.NewBridge(flagInterface)
			if err != nil {
				return err
			}
			if err = bridge.SetReadTimeout(5 * time.Millisecond); err != nil {
				return err
			}
			iface = bridge
		}
	}
	defer iface.Close()

	nicHW, err := iface.HardwareAddress6()
	if err != nil {
		return err
	}
	mtu, err := iface.MTU()
	if err != nil {
		return err
	}
	nicAddr, err := iface.IPMask()
	if err != nil {
		return err
	}
	fmt.Println("NIC hardware address:", net.HardwareAddr(nicHW[:]).String(), "mtu:", mtu, "addr:", nicAddr.String())

	var stack xnet.StackAsync
	if err := stack.Reset(xnet.StackConfig{
		Hostname:          "berkeley-http",
		RandSeed:          softRand,
		Entropy:           csrng.Read,
		HardwareAddress:   nicHW,
		MTU:               uint16(mtu),
		MaxActiveTCPPorts: 1024,
	}); err != nil {
		return err
	}

	// Packet loop goroutine (encapsulate/demux)
	go func() {
		lastAction := time.Now()
		buf := make([]byte, math.MaxUint16)
		var cap pcap.PacketBreakdown
		var frames []pcap.Frame
		pf := pcap.Formatter{FilterClasses: []pcap.FieldClass{pcap.FieldClassFlags, pcap.FieldClassOperation, pcap.FieldClassDst, pcap.FieldClassSrc, pcap.FieldClassAddress, pcap.FieldClassTimestamp}}
		var pfbuf []byte
		logFrames := func(context string, pkt []byte) error {
			if flagNoPcap {
				return nil
			}
			frames, err = cap.CaptureEthernet(frames[:0], pkt, 0)
			if err != nil {
				pkt := hex.EncodeToString(pkt)
				slog.Error(err.Error(), slog.Any("pkt", pkt))
				return err
			}
			pfbuf = fmt.Appendf(pfbuf[:0], "%-3s %3d", context, len(pkt))
			pfbuf = append(pfbuf, ' ', '[')
			pfbuf, err = pf.FormatFrames(pfbuf, frames, pkt)
			addr := stack.Addr4()
			pfbuf = bytes.ReplaceAll(pfbuf, ipv4.AppendFormatAddr(nil, addr), []byte("us"))
			pfbuf = bytes.ReplaceAll(pfbuf, ethernet.AppendAddr(nil, stack.HardwareAddr()), []byte("us"))
			pfbuf = append(pfbuf, ']', '\n')
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(pfbuf)
			return err
		}

		for {
			nwrite, err := stack.EgressEthernet(buf[:])
			if err != nil {
				log.Println("ERR:ENCAPSULATE", err)
			} else if nwrite > 0 {
				if err = logFrames("OUT", buf[:nwrite]); err != nil {
					log.Println("ERR:OUTLOG", err)
				}
				n, err := iface.Write(buf[:nwrite])
				if err != nil {
					log.Fatal("goroutine encapsulate:", err)
				} else if n != nwrite {
					log.Fatalf("mismatch written bytes %d!=%d", nwrite, n)
				}
				if flagMockClient && mockStack.Addr4() != ([4]byte{}) {
					mockStack.IngressEthernet(buf[:nwrite])
				}
			}
			if flagMockClient && mockStack.Addr4() != ([4]byte{}) {
				n, _ := mockStack.EgressEthernet(buf[:])
				if n > 0 {
					stack.IngressEthernet(buf[:n])
				}
			}

			clear(buf[:nwrite])
			ready, err := tryPoll(iface, pollTime)
			if err != nil {
				log.Fatal("goroutine poll:", err)
			}
			if !ready {
				continue
			}
			nread, err := iface.Read(buf)
			if err != nil {
				log.Fatal("goroutine read:", err)
			} else if nread > 0 {
				err = stack.IngressEthernet(buf[:nread])
				if !errors.Is(err, lneto.ErrPacketDrop) {
					if err = logFrames("IN", buf[:nread]); err != nil {
						log.Println("ERR:INLOG", err)
					}
				}
			}
			clear(buf[:nread])
			if nread == 0 && nwrite == 0 && time.Since(lastAction) > 4*time.Second {
				time.Sleep(5 * time.Millisecond)
			} else {
				lastAction = time.Now()
				runtime.Gosched()
			}
		}
	}()

	// Create blocking + Berkeley stack
	tcpPool, err := stack.NewTCPPool(xnet.TCPPoolConfig{
		PoolSize:           uint16(flagPoolSize),
		QueueSize:          3,
		TxBufSize:          mtu,
		RxBufSize:          mtu,
		EstablishedTimeout: 5 * time.Second,
		ClosingTimeout:     5 * time.Second,
		NewBackoff:         func() lneto.BackoffStrategy { return tcpBackoff },
	})
	if err != nil {
		return fmt.Errorf("creating TCP pool: %w", err)
	}
	blocking := stack.StackBlocking(stackBackoff)
	berkeley := blocking.StackGo(xnet.StackGoConfig{
		TCPPool: tcpPool,
	})

	// Perform DHCP to get address.
	rstack := stack.StackRetrying(stackBackoff)
	const dhcpTimeout = 6 * time.Second
	const dhcpRetries = 2
	var lease dhcpv4.Lease
	err = rstack.DoDHCPv4(context.Background(), &lease, xnet.DHCPv4Config{RequestedAddr: [4]byte{192, 168, 1, 96}}, dhcpTimeout, dhcpRetries)
	if err != nil {
		return fmt.Errorf("DHCP failed: %w", err)
	}
	if err = stack.AssimilateDHCPv4(&lease); err != nil {
		return fmt.Errorf("assimilating DHCP lease: %w", err)
	}
	assigned := lease.Addr().Addr()
	router, hasRouter := lease.RouterAddr()
	slog.Info("dhcp-complete", slog.String("assignedIP", string(ipv4.AppendFormatAddr(nil, assigned))), slog.String("routerIP", string(ipv4.AppendFormatAddr(nil, router))))

	// Resolve router HW and set gateway
	if hasRouter {
		routerHw, err := rstack.DoResolveHardwareAddress6(netip.AddrFrom4(router), 2*time.Second, 2)
		if err != nil {
			return fmt.Errorf("ARP resolution of router failed: %w", err)
		}
		// Set gateway on the async stack (exported API).
		stack.SetGatewayHardwareAddr(routerHw)
	} else {
		slog.Warn("dhcp-no-router: only local subnet reachable")
	}

	// Create Berkeley listener via SocketNetip
	laddr := netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(flagPort))
	ctx := context.Background()
	// sock type for STREAM is 1 (unexported constant in xnet), pass literal here.
	c, err := berkeley.SocketNetip(ctx, "tcp", syscall.AF_INET, 1, laddr, netip.AddrPort{})
	if err != nil {
		return fmt.Errorf("creating berkeley socket: %w", err)
	}
	ln, ok := c.(net.Listener)
	if !ok {
		return fmt.Errorf("berkeley socket did not return net.Listener")
	}
	defer ln.Close()

	fmt.Printf("Listening (Berkeley) on %s:%d\n", string(ipv4.AppendFormatAddr(nil, stack.Addr4())), flagPort)

	// Optionally run an in-memory mock client that dials the berkeley listener
	if flagMockClient {
		go mockClient(&stack, uint16(flagPort), lease.Addr().NetipPrefix())
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		fmt.Println("connection established from", conn.RemoteAddr().String())
		go func(c net.Conn) {
			if err := handleConnNet(c); err != nil {
				fmt.Println("handle error:", err)
			}
		}(conn)
	}
}

func handleConnNet(conn net.Conn) error {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	var hdr httpraw.HeaderV1
	needMore := true
	for needMore {
		_, err := hdr.ReadFromLimited(conn, 1024)
		if err != nil {
			return fmt.Errorf("reading request: %w", err)
		}
		var asResponse = false
		needMore, err = hdr.TryParse(asResponse)
		if err != nil && !needMore {
			return fmt.Errorf("parsing request: %w", err)
		}
	}
	method := string(hdr.Method())
	uri := string(hdr.RequestTarget())
	fmt.Printf("< %s %s\n", method, uri)

	var resp httpraw.HeaderV1
	resp.SetProtocol("HTTP/1.1")
	resp.SetStatus("200", "OK")
	resp.Set("Content-Type", "text/html")
	resp.Set("Content-Length", strconv.Itoa(len(indexhtml)))
	resp.Set("Connection", "close")
	response, err := resp.AppendResponse(nil)
	if err != nil {
		return fmt.Errorf("building response: %w", err)
	}
	response = append(response, indexhtml...)

	if _, err := conn.Write(response); err != nil {
		return fmt.Errorf("writing response: %w", err)
	}
	if flusher, ok := conn.(interface{ Close() error }); ok {
		_ = flusher.Close()
	}
	return nil
}

func clear(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

func tryPoll(iface ltesto.Interface, poll time.Duration) (dataMayBeReady bool, _ error) {
	if poller, ok := iface.(interface {
		Poll(time.Duration) (bool, error)
	}); ok {
		ready, err := poller.Poll(poll)
		return ready, err
	}
	return true, nil
}

func mockClient(stack *xnet.StackAsync, port uint16, subnet netip.Prefix) {
	target := netip.AddrPortFrom(netip.AddrFrom4(stack.Addr4()), port)
	err := mockStack.Reset(xnet.StackConfig{
		StaticAddress4:    subnet.Addr().Next().As4(),
		MaxActiveTCPPorts: 1,
		HardwareAddress:   stack.GatewayHardwareAddr(),
		Hostname:          "the-other",
		MTU:               uint16(stack.MTU()),
		RandSeed:          int64(stack.Prand32()),
		Entropy:           csrng.Read,
	})
	if err != nil {
		panic(err.Error())
	}
	var mockConn tcp.Conn
	err = mockConn.Configure(tcp.ConnConfig{
		RxBuf:             make([]byte, 2048),
		TxBuf:             make([]byte, 2048),
		TxPacketQueueSize: 4,
		Logger:            slog.Default(),
		RWBackoff:         tcpBackoff,
	})
	if err != nil {
		panic(err.Error())
	}
	err = mockStack.DialTCP(&mockConn, 1337, target)
	if err != nil {
		panic(err.Error())
	}
	deadline := time.Now().Add(time.Second)
	for time.Since(deadline) < 0 {
		runtime.Gosched()
		state := mockConn.State()
		if state == tcp.StateEstablished {
			break
		}
	}
	if mockConn.State() != tcp.StateEstablished {
		panic("mock client deadline exceeded to establish")
	}

	var hdr httpraw.HeaderV1
	hdr.SetMethod("GET")
	hdr.SetRequestTarget("/")
	hdr.SetProtocol("HTTP/1.1")
	hdr.Set("Host", string(ipv4.AppendFormatAddr(nil, stack.Addr4())))
	hdr.Set("User-Agent", "lneto-mock")
	hdr.Set("Connection", "close")
	req, err := hdr.AppendRequest(nil)
	if err != nil {
		fmt.Println("mockclient: build request:", err)
		mockConn.Close()
		return
	}
	mockConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := mockConn.Write(req); err != nil {
		fmt.Println("mockclient: write error:", err)
		mockConn.Close()
		return
	}
	_ = mockConn.Flush()
	// Read response
	rx := make([]byte, 4096)
	var page []byte
	for {
		n, err := mockConn.Read(rx)
		if n > 0 {
			page = append(page, rx[:n]...)
		}
		if err != nil {
			break
		}
	}
	fmt.Println("mockclient: received response:\n", string(page))
	mockConn.Close()
}

func stackBackoff(consecutiveBackoffs uint) time.Duration {
	if consecutiveBackoffs < 10 {
		return time.Millisecond
	}
	return 10 * time.Millisecond
}

func tcpBackoff(consecutiveBackoffs uint) time.Duration {
	const (
		minWait        = uint32(time.Microsecond)
		maxWait        = 5 * uint32(time.Millisecond)
		maxShift       = 22
		_overflowCheck = minWait << maxShift
	)
	shifted := minWait << min(consecutiveBackoffs, maxShift)
	wait := min(shifted, maxWait)
	return time.Duration(wait)
}
