//go:build !tinygo && linux && !386

package rawsock

import "syscall"

const sysaccept = syscall.SYS_ACCEPT4

// setSockaddrLen does nothing: Linux socket addresses carry no length.
func setSockaddrLen(rsa *syscall.RawSockaddrAny, n uint8) {}
