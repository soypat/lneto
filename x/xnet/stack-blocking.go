package xnet

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/tcp"
)

// Blocking waits below are bounded by their deadline instead of an iteration
// count: with a non-sleeping backoff such as [lneto.BackoffFlagGosched] a cap
// of N spins expires well before the caller's timeout (~20ms for the former
// 1000 iterations), so the timeout argument had no effect.

var (
	errDeadlineExceed = errors.New("cywnet: deadline exceeded")
)

func (s *StackAsync) StackBlocking(stackProtoBackoff lneto.BackoffStrategy) StackBlocking {
	if stackProtoBackoff == nil {
		panic("nil backoff to StackBlocking")
	}
	return StackBlocking{
		async:    s,
		_backoff: stackProtoBackoff,
	}
}

type StackBlocking struct {
	async    *StackAsync
	_backoff lneto.BackoffStrategy
}

func (s StackBlocking) nanotime() int64 {
	return s.async.mono.Nanotime()
}

func (s StackBlocking) since(start int64) time.Duration {
	return time.Duration(s.nanotime() - start)
}

func (s StackBlocking) deadlineTO(timeout time.Duration) int64 {
	return int64(timeout) + s.nanotime()
}

// DoDHCPv4 obtains a new lease into dst, see [StackAsync.DHCPv4Start].
// Unanswered messages are sent again after about 1 second, doubling each time.
// Returns [dhcpv4.ErrNAK] if refused by server and [net.ErrClosed] if aborted or superseded by another request.
// Other failures, ctx's included, abort the exchange. A done ctx returns before dropping the current lease.
// The lease is not applied to the stack, see [StackAsync.AssimilateDHCPv4].
func (s StackBlocking) DoDHCPv4(ctx context.Context, dst *dhcpv4.Lease, cfg DHCPv4Config, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := s.deadlineTO(timeout)
	xid, err := s.async.DHCPv4Start(cfg)
	if err != nil {
		return err
	}
	err = s.waitDHCPv4(ctx, xid, deadline, dst)
	if err != nil {
		s.async.dhcpv4AbortExchange(xid)
	}
	return err
}

// DoDHCPv4Close releases the lease, see [StackAsync.DHCPv4Close], returning once the RELEASE is sent: stop using its
// address then. Other failures, ctx's included, drop the lease without notifying the server. Returns [net.ErrClosed]
// if superseded by another exchange.
func (s StackBlocking) DoDHCPv4Close(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		s.async.DHCPv4Abort() // Too late to notify the server.
		return err
	}
	deadline := s.deadlineTO(timeout)
	xid, err := s.async.DHCPv4Close()
	if err != nil || xid == 0 {
		return err // No lease to release if nil.
	}
	var backoffs uint
	for expired := false; ; expired = s.checkDeadline(deadline) != nil {
		ctxErr := ctx.Err()
		state, active := s.async.DHCPv4Peek(xid)
		if !active {
			return net.ErrClosed // Superseded by another exchange.
		} else if state == dhcpv4.StateClosed {
			return nil // RELEASE sent.
		} else if ctxErr != nil || expired {
			s.async.dhcpv4AbortExchange(xid)
			if ctxErr != nil {
				return ctxErr
			}
			return errDeadlineExceed
		}
		s.backoff(backoffs)
		backoffs++
	}
}

// waitDHCPv4 polls exchange xid until it ends, writing the lease to dst on success, or until ctx is done or the deadline passes.
// Has unanswered messages sent again, see [dhcpv4.RequestNext].
func (s StackBlocking) waitDHCPv4(ctx context.Context, xid uint32, deadline int64, dst *dhcpv4.Lease) error {
	var backoffs uint
	var stateAt, sentAt int64       // Of lastState and of its message, which may have been sent again.
	lastState := dhcpv4.StateClosed // First poll sets the above.
	// Exchange is polled once more after the deadline or ctx is done: it may have ended during the last backoff.
	for expired := false; ; expired = s.checkDeadline(deadline) != nil {
		ctxErr := ctx.Err()
		now := s.nanotime()
		state, active := s.async.DHCPv4Peek(xid)
		if !active {
			return net.ErrClosed // Aborted or superseded by another request.
		} else if state == dhcpv4.StateClosed {
			return dhcpv4.ErrNAK
		} else if state == dhcpv4.StateBound {
			_, err := s.async.DHCPv4Lease(dst) // DHCP done succesfully.
			return err
		} else if ctxErr != nil {
			return ctxErr
		} else if expired {
			return errDeadlineExceed
		} else if state != lastState {
			// State change indicates something happened.
			backoffs = 0
			lastState = state
			stateAt, sentAt = now, now
		} else if _, wait := dhcpv4.RequestNext(state, time.Duration(now-stateAt), time.Duration(now-sentAt), xid); wait == 0 {
			// Done until the deadline, also if the server seems gone.
			s.async.dhcpv4RetransmitExchange(xid)
			backoffs = 0
			sentAt = now
		}
		s.backoff(backoffs)
		backoffs++
	}
}

// DoPing sends a 64-byte ICMPv4 echo to hostAddr and waits for the reply, returning the round-trip time.
// The reply is checked after each backoff, so roundtrip may exceed timeout by up to one backoff.
func (s StackBlocking) DoPing(hostAddr netip.Addr, timeout time.Duration) (roundtrip time.Duration, err error) {
	if !hostAddr.Is4() {
		return 0, lneto.ErrInvalidAddr
	}
	var buf [16]byte
	s.async.mu.Lock()
	s.async.krandRead(buf[:])
	key, err := s.async.icmp.PingStart(hostAddr.As4(), buf[:], 56) // size=56 so ICMP size is 64, like linux.
	s.async.mu.Unlock()
	if err != nil {
		return 0, err
	}
	// The request has to stay in the table until the reply arrives or the
	// wait ends, so look with PingPeek and take it out once at the end.
	start := s.nanotime()
	var backoffs uint
	var completed, exists bool = false, true
	for exists && !completed && roundtrip < timeout {
		s.backoff(backoffs) // backoff to give stack time to receive ping.
		backoffs++
		s.async.mu.Lock()
		completed, exists = s.async.icmp.PingPeek(key)
		s.async.mu.Unlock()
		roundtrip = s.since(start)
	}
	s.async.mu.Lock()
	s.async.icmp.PingPop(key)
	s.async.mu.Unlock()
	if !exists {
		return 0, net.ErrClosed // lneto.ErrAborted
	} else if completed {
		return roundtrip, nil
	}
	return 0, errDeadlineExceed
}

func (s StackBlocking) DoNTP(hostAddr netip.Addr, timeout time.Duration) (offset time.Duration, err error) {
	err = s.async.StartNTP(hostAddr)
	if err != nil {
		return -1, err
	}

	deadline := s.deadlineTO(timeout)
	var done bool
	var backoffs uint
	for ok := true; ok; ok = s.checkDeadline(deadline) == nil {
		offset, done = s.async.ResultNTPOffset()
		if done {
			return offset, nil
		}
		s.backoff(backoffs)
		backoffs++
	}
	return -1, errDeadlineExceed
}

func (s StackBlocking) DoResolveHardwareAddress6(addr netip.Addr, timeout time.Duration) (hw [6]byte, err error) {
	err = s.async.StartResolveHardwareAddress6(addr)
	if err != nil {
		return hw, err
	}
	var backoffs uint
	deadline := s.deadlineTO(timeout)
	for ok := true; ok; ok = s.checkDeadline(deadline) == nil {
		hw, err = s.async.ResultResolveHardwareAddress6(addr)
		if err == nil {
			break
		}
		s.backoff(backoffs)
		backoffs++
	}
	if err != nil {
		err = errDeadlineExceed // Loop only ends on the deadline; err is stale.
	}
	s.async.DiscardResolveHardwareAddress6(addr) // Locks the stack.
	return hw, err
}

func (s StackBlocking) DoLookupIP(dst []netip.Addr, host dns.Name, timeout time.Duration) (naddr int, err error) {
	return s.DoLookupIPType(dst, host, timeout, dns.TypeA)
}

const (
	// maxCNAMEqueries is the maximum number of queries DoLookupIPType sends while
	// following CNAME-only answers, including the query for the original host.
	maxCNAMEqueries = 3
	// cnameAnswerHeadroom is how many answer records DoLookupIPType decodes beyond len(dst)
	// for the CNAME records that precede the addresses they alias in a response.
	cnameAnswerHeadroom = 8
)

// DoLookupIPType resolves host for the given record type (dns.TypeA or dns.TypeAAAA),
// blocking until a response arrives or the timeout elapses. It writes up to len(dst) addresses
// into dst and returns how many were written. CNAME-only answers are followed with a new
// query for the canonical name.
func (s StackBlocking) DoLookupIPType(dst []netip.Addr, host dns.Name, timeout time.Duration, qtype dns.Type) (naddr int, err error) {
	if len(dst) == 0 {
		return 0, lneto.ErrShortBuffer
	}
	deadline := s.deadlineTO(timeout)
	nans := min(len(dst)+cnameAnswerHeadroom, math.MaxUint16)
	txid, err := s.async.LookupIPStart(host, qtype, uint16(nans))
	if err != nil {
		return 0, err
	}
	// Pop whichever lookup is current on return so its slot is freed, timeouts included.
	defer func() { s.async.LookupIPPop(txid) }()
	for queries := 1; ; queries++ {
		n, err := s.waitLookupIP(txid, deadline, dst)
		if err != dns.ErrUnresolvedCNAME || queries == maxCNAMEqueries {
			return n, err // nil(OK) or non-only-cname error.
		}
		hopTxid, err := s.async.LookupIPFollowCNAME(txid)
		if err != nil {
			return 0, err // txid still active: popped by defer.
		}
		txid = hopTxid
	}
}

// waitLookupIP polls the lookup txid until it is done or the deadline passes.
func (s StackBlocking) waitLookupIP(txid uint16, deadline int64, dst []netip.Addr) (n int, err error) {
	var backoffs uint
	for ok := true; ok; ok = s.checkDeadline(deadline) == nil {
		n, state, err := s.async.LookupIPResult(txid, dst)
		if !state.InProgress() {
			return n, err
		}
		s.backoff(backoffs)
		backoffs++
	}
	return 0, errDeadlineExceed
}

var errTCPFailedToConnect = errors.New("tcp failed to connect")

func (s StackBlocking) DoDialTCP(ctx context.Context, conn *tcp.Conn, localPort uint16, addrp netip.AddrPort, timeout time.Duration) (err error) {
	err = s.async.DialTCP(conn, localPort, addrp)
	if err != nil {
		return err
	}
	err = s.waitDialTCP(ctx, conn, timeout)
	if err != nil {
		conn.Abort()
	}
	return err
}

func (s StackBlocking) waitDialTCP(ctx context.Context, conn *tcp.Conn, timeout time.Duration) (err error) {
	deadline := s.deadlineTO(timeout)
	var backoffs uint
	for ok := true; ok; ok = s.checkDeadline(deadline) == nil {
		if err = ctx.Err(); err != nil {
			return err
		}
		// AwaitingSynSend before State: a SYN sent between the reads then shows as SYN-SENT.
		// Reversed, a dial could read CLOSED and then no pending SYN, and fail while healthy.
		awaitingSyn := conn.AwaitingSynSend()
		state := conn.State()
		if state == tcp.StateEstablished || state == tcp.StateCloseWait {
			return nil // In CLOSE-WAIT the peer has closed already, but what it sent can be read.
		} else if state != tcp.StateSynSent && state != tcp.StateSynRcvd && !awaitingSyn {
			// Unexpected state, abort and terminate connection.
			if err = conn.Err(); err != nil {
				return err
			}
			return errTCPFailedToConnect
		}
		s.backoff(backoffs)
		backoffs++
	}
	return errDeadlineExceed
}

func (s StackBlocking) checkDeadline(deadline int64) error {
	if s.nanotime() > deadline {
		return errDeadlineExceed
	}
	return nil
}

func (s StackBlocking) backoff(consecutiveBackoffs uint) {
	backoff(s._backoff, consecutiveBackoffs)
}

func backoff(bo lneto.BackoffStrategy, consecutiveBackoffs uint) {
	bo.Do(consecutiveBackoffs)
}
