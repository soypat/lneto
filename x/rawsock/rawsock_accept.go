//go:build !tinygo && (darwin || (linux && !386))

package rawsock

import (
	"net/netip"
	"syscall"
	"unsafe"
)

// accept accepts a connection on fd. The syscall is made by hand because
// [syscall.Accept] allocates the [syscall.Sockaddr] it returns, one per
// accepted connection: the kernel is given address storage this call owns
// instead, and the address is read out of it.
func accept(fd int) (nfd int, remote Addr, err error) {
	var rsa syscall.RawSockaddrAny
	salen := uint32(unsafe.Sizeof(rsa))
	r1, _, errno := syscall.Syscall6(sysaccept, uintptr(fd),
		uintptr(unsafe.Pointer(&rsa)), uintptr(unsafe.Pointer(&salen)), 0, 0, 0)
	if errno != 0 {
		return -1, remote, errno
	}
	return int(r1), addrOf(&rsa), nil
}

// rawConnect starts connecting fd to raddr. Like accept it makes the syscall
// by hand, so the socket address lives on the stack: [syscall.Connect] takes a
// [syscall.Sockaddr] interface, whose value escapes.
func rawConnect(fd int, raddr netip.AddrPort) error {
	var rsa syscall.RawSockaddrAny
	salen := putSockaddr(&rsa, raddr)
	_, _, errno := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd),
		uintptr(unsafe.Pointer(&rsa)), uintptr(salen))
	if errno != 0 {
		return errno
	}
	return nil
}

// sockname returns the local address fd is bound to, without the allocation
// [syscall.Getsockname] makes for its result.
func sockname(fd int) (Addr, error) {
	var rsa syscall.RawSockaddrAny
	salen := uint32(unsafe.Sizeof(rsa))
	_, _, errno := syscall.Syscall(syscall.SYS_GETSOCKNAME, uintptr(fd),
		uintptr(unsafe.Pointer(&rsa)), uintptr(unsafe.Pointer(&salen)))
	if errno != 0 {
		return Addr{}, errno
	}
	return addrOf(&rsa), nil
}

// putSockaddr writes ap into rsa as the kernel expects it and returns the
// length of the address written. ap must be IPv4 or a zoneless IPv6 address.
func putSockaddr(rsa *syscall.RawSockaddrAny, ap netip.AddrPort) uint32 {
	*rsa = syscall.RawSockaddrAny{}
	if ip := ap.Addr(); ip.Is4() {
		sa4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
		sa4.Family = syscall.AF_INET
		sa4.Addr = ip.As4()
		putPort(&sa4.Port, ap.Port())
		setSockaddrLen(rsa, syscall.SizeofSockaddrInet4)
		return syscall.SizeofSockaddrInet4
	}
	sa6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
	sa6.Family = syscall.AF_INET6
	sa6.Addr = ap.Addr().As16()
	putPort(&sa6.Port, ap.Port())
	setSockaddrLen(rsa, syscall.SizeofSockaddrInet6)
	return syscall.SizeofSockaddrInet6
}

// addrOf reads the IPv4 or IPv6 address in rsa, or returns the zero Addr for
// any other family.
func addrOf(rsa *syscall.RawSockaddrAny) Addr {
	switch rsa.Addr.Family {
	case syscall.AF_INET:
		sa4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
		return Addr(netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), getPort(&sa4.Port)))
	case syscall.AF_INET6:
		sa6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
		return Addr(netip.AddrPortFrom(netip.AddrFrom16(sa6.Addr), getPort(&sa6.Port)))
	}
	return Addr{}
}

// A socket address holds its port in network byte order whatever the host
// byte order.

func getPort(p *uint16) uint16 {
	b := (*[2]byte)(unsafe.Pointer(p))
	return uint16(b[0])<<8 | uint16(b[1])
}

func putPort(p *uint16, port uint16) {
	b := (*[2]byte)(unsafe.Pointer(p))
	b[0], b[1] = byte(port>>8), byte(port)
}
