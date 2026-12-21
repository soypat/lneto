package main

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/x/netdev"
	"github.com/soypat/lneto/x/xnet"
)

// compile-time interface checks.
var _ lneto.BackoffStrategy = backoff
var _ netdev.Stack = (*xnet.Netstack)(nil)
var _setupConnParams connectParams // is opaque type

func SetupDevice(connParams connectParams) (*xnet.Netstack, *netdev.Runner[ConnectParams], error) {
	_setupConnParams = connParams
	// Link: power up chip and join network. Some chips only know their MAC after joining.
	var dev Netdev
	err := dev.Init()
	if err != nil {
		return nil, nil, makeErr("device init", err)
	}
	dev.LinkNotify(dev.onLinkChange)
	err = dev.LinkConnect(connParams)
	if err != nil {
		return nil, nil, makeErr("link connect", err)
	}
	dev._connected.Store(true)
	hw, err := dev.HardwareAddr6()
	if err != nil {
		return nil, nil, makeErr("hardware addr", err)
	}
	// Stack: protocol state and sockets.
	var stack xnet.Netstack
	err = stack.Reset(stackConfig(hw))
	if err != nil {
		return nil, nil, makeErr("stack reset", err)
	}
	err = stack.EnableICMP(true)
	if err != nil {
		return nil, nil, makeErr("enabling icmp", err)
	}
	// Runner: moves frames between device and stack.
	var iface netdev.Interface[ConnectParams]
	err = iface.Init(&dev, &dev, netdev.InterfaceConfig{})
	if err != nil {
		return nil, nil, makeErr("netdev iface init", err)
	}
	var runner netdev.Runner[ConnectParams]
	err = runner.Configure(netdev.RunnerConfig[ConnectParams]{
		Buffers: iface.RunnerBuffers(2),
		Backoff: backoff,
		Flags:   dev.RunnerFlags(),
	})
	if err != nil {
		return nil, nil, makeErr("netdev runner config", err)
	}

	// Goroutine handling packets to and from Stack-Device interface with [netdev.Runner.Run].
	// Needed before enabling DHCP, or else no data will be sent nor received from stack. Lneto requires users to handle goroutines.
	go runNetdev(context.Background(), &dev, &runner, &iface, &stack)

	// Application: request address and report runner state.
	start := time.Now() // Lease times count from the request.
	assigned, gateway, subnetBits, err := stack.EnableDHCP(context.Background(), true, netip.Addr{})
	if err != nil {
		return nil, nil, makeErr("dhcp enable", err)
	}
	println("assigned", assigned.String(), "gateway", gateway.String(), "subnet", subnetBits)
	go maintainDHCP(context.Background(), &stack, start)
	return &stack, &runner, nil
}

func runNetdev(ctx context.Context, dev *Netdev, runner *netdev.Runner[ConnectParams], iface *netdev.Interface[ConnectParams], stack netdev.Stack) {
	nfail := 0
	for {
		err := runner.Run(ctx, iface, stack)
		if err != nil {
			nfail++
			for nfail > 5 {
				println("runner goroutine failed too many times, end net loop:", err.Error())
				time.Sleep(time.Second)
			}
			println("runner goroutine failure:", err.Error())
		} else {
			for {
				println("runner terminated without error, connected=", dev.IsConnected())
				if err := ctx.Err(); err != nil {
					println("ctx err:", err.Error())
				}
				time.Sleep(time.Second)
			}
		}
		time.Sleep(time.Second) // Retry in a bit.
	}
}

const dhcpTimeout = 4 * time.Second // Per exchange.

// maintainDHCP keeps the lease requested at start: renews it from T1, rebinds it from T2
// and requests a new one once refused or expired. See RFC 2131 section 4.4.5.
func maintainDHCP(ctx context.Context, stack *xnet.Netstack, start time.Time) {
	async := stack.StackAsync()
	blk := async.StackBlocking(backoff)
	var lease xnet.DHCPResults
	err := async.DHCPv4Results(&lease)
	if err != nil {
		println("dhcp: no lease to keep:", err.Error())
		return
	}
	failed := dhcpv4.LeaseKeep // Step just tried without answer.
	for ctx.Err() == nil {
		step, wait := dhcpv4.LeaseNext(lease.TRenewal, lease.TRebind, lease.TLease, time.Since(start), failed)
		if step == dhcpv4.LeaseKeep {
			println("dhcp: lease does not expire")
			return
		} else if wait > 0 {
			sleep(ctx, wait)
			failed = dhcpv4.LeaseKeep
			continue
		}
		reqStart := time.Now()
		switch step {
		case dhcpv4.LeaseRenew:
			err = blk.DoDHCPv4Renew(ctx, &lease, dhcpTimeout)
		case dhcpv4.LeaseRebind:
			err = blk.DoDHCPv4Rebind(ctx, &lease, dhcpTimeout)
		}
		if step == dhcpv4.LeaseRestart || errors.Is(err, dhcpv4.ErrNAK) {
			println("dhcp: lease lost, requesting new one")
			start = restartDHCP(ctx, stack, &lease)
			continue
		}
		if err != nil {
			failed = step
			println("dhcp: extending lease failed:", err.Error())
			continue
		}
		start = reqStart // Lease times count from the request.
		err = async.AssimilateDHCPResults(&lease)
		if err != nil {
			println("dhcp: applying extended lease:", err.Error())
		}
	}
}

// restartDHCP gives up the stack address and blocks until a new lease is written to lease.
// Returns when the lease was requested, from which its times count.
func restartDHCP(ctx context.Context, stack *xnet.Netstack, lease *xnet.DHCPResults) (start time.Time) {
	async := stack.StackAsync()
	err := async.SetAddr4([4]byte{}) // Address no longer ours.
	if err != nil {
		println("dhcp: clearing address:", err.Error())
	}
	for ctx.Err() == nil {
		start = time.Now()
		_, _, _, err = stack.EnableDHCP(ctx, true, netip.Addr{})
		if err == nil {
			err = async.DHCPv4Results(lease)
		}
		if err == nil {
			return start
		}
		println("dhcp: requesting lease failed:", err.Error())
		sleep(ctx, dhcpTimeout)
	}
	return start
}

// sleep blocks for d or until ctx is done.
func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	timer.Stop()
}

func backoff(consecutiveBackoffs uint) time.Duration {
	return 5 * time.Millisecond
}

func stackConfig(hw [6]byte) xnet.NetstackConfig {
	return xnet.NetstackConfig{
		StackConfig: xnet.StackConfig{
			Entropy:           Entropy,
			RandSeed:          time.Now().UnixNano() | 1,
			Hostname:          "lneto-mwe",
			MaxActiveTCPPorts: 4,
			MaxActiveUDPPorts: 4,
			ICMPQueueLimit:    1,
			MTU:               1500,
			PassivePeers:      4,
			HardwareAddress:   hw,
		},
		BackoffStack: backoff,
		TCPPoolConfig: xnet.TCPPoolConfig{
			PoolSize:           4,
			QueueSize:          4,
			TxBufSize:          2048,
			RxBufSize:          512,
			NewBackoff:         func() lneto.BackoffStrategy { return backoff },
			EstablishedTimeout: 5 * time.Second,
			ClosingTimeout:     3 * time.Second,
		},
	}
}

func failIfErr(msg string, err error) {
	if err != nil {
		fail(msg, err)
	}
	println("PASS", msg)
}

func fail(msg string, err error) {
	var errstr string
	if err != nil {
		errstr = err.Error()
	}
	for {
		println("FAIL:", msg, errstr)
		time.Sleep(time.Second)
	}
}

func makeErr(ctx string, err error) error {
	return errors.New(ctx + ": " + err.Error())
}
