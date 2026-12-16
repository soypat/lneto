//go:build !tinygo

package rawsock

import (
	"net/netip"
	"syscall"
)

// accept accepts a connection on fd. linux/386 has no accept4 syscall number:
// socket calls go through socketcall(2), which only the syscall package wraps,
// so this allocates the returned [syscall.Sockaddr], and connect and
// getsockname allocate theirs likewise.
func accept(fd int) (nfd int, remote Addr, err error) {
	nfd, sa, err := syscall.Accept4(fd, 0)
	if err != nil {
		return -1, remote, err
	}
	return nfd, addrOf(sa), nil
}

// rawConnect starts connecting fd to raddr, allocating the address as accept
// does.
func rawConnect(fd int, raddr netip.AddrPort) error {
	if ip := raddr.Addr(); ip.Is4() {
		return syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(raddr.Port()), Addr: ip.As4()})
	}
	return syscall.Connect(fd, &syscall.SockaddrInet6{Port: int(raddr.Port()), Addr: raddr.Addr().As16()})
}

// sockname returns the local address fd is bound to.
func sockname(fd int) (Addr, error) {
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return Addr{}, err
	}
	return addrOf(sa), nil
}

// addrOf reads an IPv4 or IPv6 socket address, or returns the zero Addr for
// any other family.
func addrOf(sa syscall.Sockaddr) Addr {
	switch sa := sa.(type) {
	case *syscall.SockaddrInet4:
		return Addr(netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port)))
	case *syscall.SockaddrInet6:
		return Addr(netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), uint16(sa.Port)))
	}
	return Addr{}
}
