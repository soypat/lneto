//go:build linux && !tinygo

package internal

import (
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// TestTapPollInterrupted has signals interrupt Poll, as those of the Go runtime to preempt goroutines do.
func TestTapPollInterrupted(t *testing.T) {
	tap, err := NewTap("", netip.Prefix{}) // Kernel picks name. Gone on close.
	if err != nil {
		t.Skip("needs CAP_NET_ADMIN:", err)
	}
	defer tap.Close()
	runtime.LockOSThread() // Signals are for the thread which polls.
	defer runtime.UnlockOSThread()
	thread := syscall.Gettid()
	const timeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		const signals = 5 // Less than are retried, so when they arrive does not matter.
		var err error
		for range signals {
			time.Sleep(timeout / 10)
			if err == nil {
				err = syscall.Tgkill(syscall.Getpid(), thread, syscall.SIGURG)
			}
		}
		done <- err
	}()
	ready, err := tap.Poll(timeout)
	if err != nil || ready {
		t.Errorf("want neither data nor error, got %v,%v", ready, err)
	}
	if err = <-done; err != nil {
		t.Fatal("signaling:", err)
	}
}
