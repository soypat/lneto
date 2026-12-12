//go:build !tinygo && (linux || darwin)

package rawsock

// pollFd is struct pollfd of poll(2), alike on Linux and Darwin.
type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

const pollOut = 0x4 // POLLOUT, alike on Linux and Darwin.
