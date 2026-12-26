package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/x/xnet"
)

const pollTime = 5 * time.Millisecond
const protoTimeout = 5 * time.Second
const protoRetries = 3

const (
	tcpBufsize         = 2048
	tcpPacketQueueSize = 4
	// Number of connections in TCP pool.
	tcpConnPoolSize = 20
	// EstablishedTimeout sets the timeout for a TCP connection since it is acquired until it is established.
	// If the connection does not establish in this time it will be closed by the pool.
	tcpEstablishedTimeout = 4 * time.Second
	tcpCloseTimeout       = protoTimeout
)

var start = time.Now()

var nanotime = func() int64 {
	return time.Since(start).Nanoseconds() // Guaranteed monotonic for Go.
}

var network Interface

type Interface interface {
	SendEth(frame []byte) error
	RecvEth(dst []byte) (int, error)
	HardwareAddress6() ([6]byte, error)
	MaxFrameLength() (int, error)
}

func main() {
	var stack xnet.StackAsync
	ctx := context.Background()
	if err := run(ctx, &stack); err != nil {
		os.Stdout.WriteString(err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, stack *xnet.StackAsync) error {
	hwaddr, err := network.HardwareAddress6()
	if err != nil {
		return err
	}
	framelen, err := network.MaxFrameLength()
	if err != nil {
		return err
	}
	err = stack.Reset(xnet.StackConfig{
		Hostname: "lneto-mwe",
		RandSeed: time.Now().UnixNano(),
		Entropy:  entropy,
		// A passive TCP listener to many remote ports takes up one spot, active TCP clients to one remote port take up a spot.
		MaxActiveTCPPorts: 1,
		// MaxUDPConns: 1 , // For MDNS support.
		// AcceptMulticast: true, // For MDNS.
		MTU:             uint16(framelen - ethernet.MaxOverheadSize),
		HardwareAddress: hwaddr,
		Nanotime:        nanotime,
	})
	if err != nil {
		return makeMsgErr("configuring stack", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Start stack routine to leverage easy to use blocking+retrying APIs.
	// Other option is to instead use async API which leads to more verbose
	// and more stateful code.
	go stackLoop(ctx, stack)
	rstack := stack.StackRetrying(stackBackoff)
	var lease dhcpv4.Lease
	err = rstack.DoDHCPv4(ctx, &lease, xnet.DHCPv4Config{}, protoTimeout, protoRetries)
	if err != nil {
		return makeMsgErr("doing DHCP", err)
	}
	err = stack.AssimilateDHCPv4(&lease)
	if err != nil {
		return makeMsgErr("assimilating DHCP", err)
	}
	if router, ok := lease.RouterAddr(); ok { // Without router only the local subnet is reachable.
		gateway, err := rstack.DoResolveHardwareAddress6(netip.AddrFrom4(router), protoTimeout, protoRetries)
		if err != nil {
			return makeMsgErr("resolving Router MAC", err)
		}
		stack.SetGatewayHardwareAddr(gateway)
	}
	if !OnlyTCP { // Can exclude DNS and NTP from binary with onlytcp flag.
		var addrs [1]netip.Addr
		_, err := rstack.DoLookupIP(addrs[:], dns.MustNewName("pool.ntp.org"), time.Second, 2)
		if err != nil {
			return err
		}
		offset, err := rstack.DoNTP(addrs[0], time.Second, 2)
		if err == nil {
			os.Stdout.WriteString(offset.String())
		}
	}
	tcpPool, err := stack.NewTCPPool(xnet.TCPPoolConfig{
		PoolSize:           tcpConnPoolSize,
		QueueSize:          tcpPacketQueueSize,
		TxBufSize:          tcpBufsize,
		RxBufSize:          tcpBufsize,
		EstablishedTimeout: tcpEstablishedTimeout,
		ClosingTimeout:     tcpCloseTimeout,
		NewBackoff:         func() lneto.BackoffStrategy { return tcpBackoff },
	})
	if err != nil {
		return makeMsgErr("creating TCP pool", err)
	}
	gostack := stack.StackBlocking(stackBackoff).StackGo(xnet.StackGoConfig{
		TCPPool: tcpPool,
	})

	laddr := net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4(stack.Addr4()), 80))
	// raddr := net.TCPAddr{} // If active (client) connection then set raddr in which case a net.Conn type is returned.
	const sockstream = 0x1
	c, err := gostack.Socket(ctx, "tcp", syscall.AF_INET, sockstream, laddr, nil)
	if err != nil {
		return makeMsgErr("creating AF_INET stream socket", err)
	}
	listener := c.(net.Listener)
	for ctx.Err() == nil {
		time.Sleep(pollTime)
		conn, err := listener.Accept()
		if err != nil {
			err = makeMsgErr("listener.Accept failed", err)
			break
		}
		go handleConn(conn)
	}
	return err
}

func handleConn(conn net.Conn) {
	// Always close conn on finishing work so connection is reused.
	defer conn.Close()

	// Do something with conn.
	conn.Write([]byte("Hello!"))
}

func stackLoop(ctx context.Context, stack *xnet.StackAsync) {
	// Enables logging of packets.
	var cap xnet.CapturePrinter
	if !OnlyTCP {
		must(cap.Configure(os.Stdout, xnet.CapturePrinterConfig{
			Now:           time.Now,
			TimePrecision: 3,
		}))
	}
	frameLength, _ := network.MaxFrameLength()
	buf := make([]byte, frameLength)
	for ctx.Err() == nil {
		nwrite, err := stack.EgressEthernet(buf[:])
		if err != nil {
			os.Stderr.WriteString(err.Error())
		} else if nwrite > 0 {
			network.SendEth(buf[:nwrite])
			if !OnlyTCP {
				cap.PrintEthernet("OUT", buf[:nwrite])
			}
		}
		nread, err := network.RecvEth(buf[:])
		if err != nil {
			os.Stderr.WriteString(err.Error())
		} else if nread > 0 {
			err = stack.IngressEthernet(buf[:nread])
			if err != nil && err != lneto.ErrPacketDrop {
				os.Stderr.WriteString(err.Error())
			} else if !OnlyTCP {
				cap.PrintEthernet("IN ", buf[:nread])
			}
		}
		if nwrite == 0 && nread == 0 {
			time.Sleep(pollTime)
		}
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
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

func makeMsgErr(msg string, err error) error {
	return errors.New(msg + ": " + err.Error())
}

func entropy(b []byte) (int, error) {
	// Whenever possible use a good entropy source.
	// This example is a MWE meant to compile for the Pico
	// so we omit using crypto/rand.Read. When you can use it.
	for i := range b {
		time.Sleep(time.Microsecond)
		b[i] = byte(nanotime())
	}
	return len(b), nil
}
