package internet

import (
	"encoding/binary"
	"io"
	"log/slog"
	"math"
	"strconv"
	"sync/atomic"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/internal"
	"github.com/soypat/lneto/tcp"
)

type StackPorts struct {
	connID     atomic.Uint32
	handlers   handlers
	dstPortOff uint16
	protocol   uint16
	// rstQueue stores pending RST responses for TCP SYNs to unregistered ports.
	rstQueue tcp.RSTQueue
}

// NextFreePort returns the next free port in range [start,start+numToCheck*increment). 0 returned if none found.
func (ps *StackPorts) NextFreePort(start, increment, numToCheck uint16) uint16 {
	return ps.handlers.nextFreePort(start, increment, numToCheck)
}

func (ps *StackPorts) ResetUDP(maxNodes uint16) error {
	return ps.Reset(uint64(lneto.IPProtoUDP), 2, maxNodes)
}

func (ps *StackPorts) ResetTCP(maxNodes uint16) error {
	return ps.Reset(uint64(lneto.IPProtoTCP), 2, maxNodes)
}

func (ps *StackPorts) Reset(protocol uint64, dstPortOffset, maxNodes uint16) error {
	if protocol > math.MaxUint16 {
		return lneto.ErrInvalidConfig
	}
	ps.handlers.reset("StackPorts(proto="+strconv.Itoa(int(protocol))+")", int(maxNodes))
	connID := ps.connID.Load()
	*ps = StackPorts{
		handlers:   ps.handlers,
		dstPortOff: dstPortOffset,
		protocol:   uint16(protocol),
	}
	ps.connID.Store(connID + 1)
	return nil
}

func (ps *StackPorts) LocalPort() uint16 { return 0 }

func (ps *StackPorts) Protocol() uint64 { return uint64(ps.protocol) }

func (ps *StackPorts) ConnectionID() *atomic.Uint32 { return &ps.connID }

func (ps *StackPorts) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (n int, err error) {
	if int(ps.dstPortOff)+offsetToFrame+2 > len(carrierData) {
		return 0, io.ErrShortBuffer
	}
	_, n, err = ps.handlers.encapsulateAny(carrierData, offsetToIP, offsetToFrame)
	if n == 0 {
		n, _ = ps.rstQueue.Drain(carrierData, offsetToIP, offsetToFrame)
	}
	return n, err
}

func (ps *StackPorts) Demux(b []byte, offset int) (err error) {
	if int(ps.dstPortOff)+offset+2 > len(b) {
		return io.ErrShortBuffer
	}
	port := binary.BigEndian.Uint16(b[int(ps.dstPortOff)+offset:])
	_, err = ps.handlers.demuxByPort(b, offset, port)
	if err == lneto.ErrPacketDrop && ps.protocol == uint16(lneto.IPProtoTCP) && offset+14 <= len(b) {
		// RFC 9293 §3.10.7.1: RST for SYN to port with no listener.
		flags := binary.BigEndian.Uint16(b[offset+12:]) & 0x01ff
		const flagSYN, flagRST, flagACK = 0x02, 0x04, 0x10
		if flags&flagSYN != 0 && flags&(flagRST|flagACK) == 0 {
			srcaddr, _, _, _, iperr := internal.GetIPAddr(b)
			if iperr == nil {
				remotePort := binary.BigEndian.Uint16(b[offset:])
				segSeq := tcp.Value(binary.BigEndian.Uint32(b[offset+4:]))
				ps.rstQueue.Queue(srcaddr, remotePort, port, 0, segSeq+1, tcp.FlagRST|tcp.FlagACK)
			}
		}
	}
	return err
}

// Register registers a port StackNode on StackPorts.
func (ps *StackPorts) Register(h lneto.StackNode) error {
	port := h.LocalPort()
	proto := h.Protocol()
	if port <= 0 {
		return lneto.ErrZeroSource
	} else if proto != uint64(ps.protocol) {
		return lneto.ErrInvalidConfig
	}
	return ps.handlers.registerByPortProto(nodeFromStackNode(h, port, proto, nil))
}

// StackPortsMACFiltered is a StackPorts implementation but that avoids calling encapsulate on nodes
// with a non-nil MAC address registered via Register method that is set to all zero values.
// If the address is set to nil no filtering occurs. MAC Address is set automatically on the ethernet frame by StackPortsMACFiltered when non-nil.
type StackPortsMACFiltered struct {
	sp StackPorts
}

// NextFreePort returns the next free port in range [start,start+numToCheck*increment). 0 returned if none found.
func (mfsp *StackPortsMACFiltered) NextFreePort(start, increment, numToCheck uint16) uint16 {
	return mfsp.sp.NextFreePort(start, increment, numToCheck)
}

// RegisterMACFiltered registers a port StackNode. macAddr only affects egress, see [StackPortsMACFiltered].
func (mfsp *StackPortsMACFiltered) RegisterMACFiltered(h lneto.StackNode, macAddr []byte) error {
	return mfsp.register(h, macAddr, false)
}

// RegisterBroadcast is like RegisterMACFiltered and also permits h to receive IPv4 broadcasts
// until its registration ends. See [StackIPv4.SetBroadcastPorts4].
func (mfsp *StackPortsMACFiltered) RegisterBroadcast(h lneto.StackNode, macAddr []byte) error {
	return mfsp.register(h, macAddr, true)
}

// acceptsBroadcast returns true if the node registered on port may receive broadcasts.
func (mfsp *StackPortsMACFiltered) acceptsBroadcast(port uint16) bool {
	node := mfsp.sp.handlers.nodeByPort(port)
	return node != nil && node.broadcast
}

func (mfsp *StackPortsMACFiltered) register(h lneto.StackNode, macAddr []byte, broadcast bool) error {
	// TODO(soypat): We can likely constrain memory and the slice lifetime if StackPortsMACFiltered owns it
	// or better yet, if the handlers node slice owns the memory. We need to think carefully of who has write access (the ARP and NDP handlers)
	// and make sure that they never write after the connection has been terminated. Idea:
	// RegisterMACFiltered(h lneto.StackNode, filterMAC bool) (macAddr *[6]byte, connIDthing *uint8, err error)
	port := h.LocalPort()
	proto := h.Protocol()
	if port <= 0 {
		return lneto.ErrZeroSource
	} else if proto != uint64(mfsp.sp.protocol) {
		return lneto.ErrInvalidConfig
	} else if macAddr != nil && len(macAddr) != 6 {
		return lneto.ErrInvalidAddr
	}
	node := nodeFromStackNode(h, port, proto, macAddr)
	node.broadcast = broadcast
	return mfsp.sp.handlers.registerByPortProto(node)
}

func (ps *StackPortsMACFiltered) ResetUDP(maxNodes uint16) {
	ps.sp.ResetUDP(maxNodes) // Can't error.
}

func (ps *StackPortsMACFiltered) ResetTCP(maxNodes uint16) {
	ps.sp.ResetTCP(maxNodes) // Can't error.
}

func (ps *StackPortsMACFiltered) Reset(protocol uint64, dstPortOffset, maxNodes uint16) error {
	return ps.sp.Reset(protocol, dstPortOffset, maxNodes)
}

func (ps *StackPortsMACFiltered) LocalPort() uint16 { return 0 }

func (ps *StackPortsMACFiltered) Protocol() uint64 { return uint64(ps.sp.protocol) }

func (ps *StackPortsMACFiltered) ConnectionID() *atomic.Uint32 { return &ps.sp.connID }

func (ps *StackPortsMACFiltered) Demux(b []byte, offset int) (err error) {
	// No MAC Filtering on ingress. TODO?
	return ps.sp.Demux(b, offset)
}

func (ps *StackPortsMACFiltered) Encapsulate(carrierData []byte, offsetToIP, offsetToFrame int) (n int, err error) {
	if int(ps.sp.dstPortOff)+offsetToFrame+2 > len(carrierData) {
		return 0, io.ErrShortBuffer
	}
	h := &ps.sp.handlers
	for i := range h.nodes {
		node := &h.nodes[i]
		if node.IsInvalid() || (len(node.remoteAddr) > 0 && internal.IsZeroed(node.remoteAddr...)) {
			continue
		}
		n, err = node.callbacks.Encapsulate(carrierData, offsetToIP, offsetToFrame)
		if h.tryHandleError(node, err) {
			err = nil // CLOSE error handled gracefully by deleting node.
		}
		if n > 0 {
			if len(node.remoteAddr) == 6 && offsetToIP >= 14 {
				efrm, _ := ethernet.NewFrame(carrierData[offsetToIP-14:])
				*efrm.DestinationHardwareAddr() = [6]byte(node.remoteAddr)
			}
			return n, err
		} else if err != nil {
			// Make sure not to hang on one handler that keeps returning an error.
			h.error("handlers:encapsulate", slog.String("func", "encapsulateAny"), slog.String("ctx", h.context), slog.String("err", err.Error()))
		}
	}
	if n, _ := ps.sp.rstQueue.Drain(carrierData, offsetToIP, offsetToFrame); n > 0 {
		return n, nil
	}
	return 0, err // Return last written error.
}
