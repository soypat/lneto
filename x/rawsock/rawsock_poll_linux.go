//go:build !tinygo && linux

package rawsock

import (
	"syscall"
	"time"
	"unsafe"
)

// pollWritable waits for fd to become writable for at most timeout, or
// indefinitely if it is zero, and reports whether it did. It calls ppoll(2):
// newer architectures such as arm64 have no poll(2).
func pollWritable(fd int, timeout time.Duration) (bool, error) {
	pfd := pollFd{fd: int32(fd), events: pollOut}
	var ts syscall.Timespec
	var tsp *syscall.Timespec // Nil: wait indefinitely.
	if timeout > 0 {
		ts = syscall.NsecToTimespec(int64(timeout))
		tsp = &ts
	}
	n, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1,
		uintptr(unsafe.Pointer(tsp)), 0, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return n > 0, nil
}
