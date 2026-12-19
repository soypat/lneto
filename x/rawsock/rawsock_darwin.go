//go:build !tinygo && darwin

package rawsock

import (
	"syscall"
	"time"
	"unsafe"
)

const sysaccept = syscall.SYS_ACCEPT

// setSockaddrLen sets the length BSD socket addresses carry in their first
// byte.
func setSockaddrLen(rsa *syscall.RawSockaddrAny, n uint8) { rsa.Addr.Len = n }

// pollWritable waits for fd to become writable for at most timeout, or
// indefinitely if it is zero, and reports whether it did.
func pollWritable(fd int, timeout time.Duration) (bool, error) {
	pfd := pollFd{fd: int32(fd), events: pollOut}
	ms := -1
	if timeout > 0 {
		ms = int((timeout + time.Millisecond - 1) / time.Millisecond) // Round up, so as not to wake early.
	}
	n, _, errno := syscall.Syscall(syscall.SYS_POLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(ms))
	if errno != 0 {
		return false, errno
	}
	return n > 0, nil
}
