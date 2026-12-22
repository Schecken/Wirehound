//go:build linux && wirehound_openwrt

package source

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
	"wirehound/internal/capture"
	"wirehound/internal/passive"

	"golang.org/x/sys/unix"
)

// Retain only headers in reusable blocks except for selected opening packets.
// MSG_TRUNC supplies the original length even on jumbo frames.
const openingSnap = 1536

type routerNames struct {
	passive.Directory
	app *passive.Applications
}

func (r routerNames) Applications() *passive.Applications { return r.app }
func (dev *linuxDevice) naming(d passive.Directory) passive.Directory {
	if pm, ok := d.(routerEngines); ok {
		dev.modules = pm
		return d
	}
	return routerNames{d, passive.NewSessions()}
}

const linuxSnap = 96

type routerEngines interface {
	RouterSampling() bool
	RouterHTTP() bool
	RouterIDS() bool
}
type linuxDevice struct {
	batch    routerBatch
	modules  routerEngines
	counters *os.File
	fd       int
	drops    uint32
	buf      []byte
}

func OpenDevice(name string, uid, gid, snap int, plugins bool) (HeaderReader, error) {
	if uid <= 0 || gid <= 0 || uid > 2147483647 || gid > 2147483647 || os.Geteuid() != 0 {
		return nil, errors.New("monitor needs privileged startup and a non-root service identity")
	}
	if snap != linuxSnap {
		return nil, errors.New("OpenWrt does not support external packet engines")
	}
	d, err := openLAN(name)
	if err != nil {
		return nil, err
	}
	d.counters, _ = os.Open("/proc/net/nf_conntrack")
	if err = dropRouterPrivileges(uid, gid); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func dropRouterPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	if os.Geteuid() != uid || os.Getuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return errors.New("service identity mismatch")
	}
	return nil
}

// The socket is bound before plugin and store startup. Give bursts room
// while those initialise, without reserving pages on idle devices.
// Return the requested value before Linux doubles it for bookkeeping.
func routerReceiveBuffer(info string) int {
	for line := range strings.SplitSeq(info, "\n") {
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[2] == "kB" {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil && kb >= 224*1024 {
				return 4 << 20
			}
		}
		break
	}
	return 1 << 20
}

func openLAN(name string) (*linuxDevice, error) {
	nic, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if len(nic.HardwareAddr) != 6 || nic.Flags&net.FlagLoopback != 0 || nic.Flags&net.FlagUp == 0 {
		return nil, errors.New("choose an active Ethernet LAN interface")
	}
	// Protocol zero prevents capture on unrelated interfaces before bind.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	d := &linuxDevice{fd: fd}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10); err != nil {
		return nil, err
	}
	// Restricted hosts keep the regular kernel-clamped buffer above.
	info, _ := os.ReadFile("/proc/meminfo")
	target := routerReceiveBuffer(string(info))
	if size, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil && size < 2*target {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, target)
	}
	proto := binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL})
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: nic.Index}); err != nil {
		return nil, err
	}
	ok = true
	return d, nil
}
func (d *linuxDevice) Close() error {
	if d.counters != nil {
		d.counters.Close()
	}
	return unix.Close(d.fd)
}
func (d *linuxDevice) blockSize() int { return 64 << 10 }
func (d *linuxDevice) ReadBlock() ([]byte, uint32, error) {
	if d.buf == nil {
		d.buf = make([]byte, d.blockSize())
	}
	return d.readInto(d.buf)
}

// Use the existing little-endian BPF block decoder on every target.
// Keep the Ethernet data intact and advance to an eight-byte boundary.
func linuxRecord(b []byte, wire int, at time.Time) int {
	return routerRecord(b, wire, min(linuxSnap, wire), at)
}
func routerRecord(b []byte, wire, n int, at time.Time) int {
	le := binary.LittleEndian
	le.PutUint64(b, uint64(at.Unix()))
	le.PutUint64(b[8:], uint64(at.Nanosecond()/1000))
	le.PutUint32(b[16:], uint32(n))
	le.PutUint32(b[20:], uint32(wire))
	le.PutUint16(b[24:], 32)
	return (32 + n + 7) &^ 7
}

// Linux struct mmsghdr. The embedded native msghdr supplies the
// architecture-specific pointer alignment, including trailing padding.
type routerMessage struct {
	header unix.Msghdr
	length uint32
}
type routerBatch struct {
	messages [16]routerMessage
	vectors  [16]unix.Iovec
	single   bool
}

// Linux can deliver coalesced frames larger than the interface MTU.
// Only active IDS receives up to the private engine's PCAP limit.
const idsSnap = 16 << 10

// Receive directly into reserved slots in the caller's reusable block.
// Neither a timeout nor a minimum batch size delays a lone packet.
func (q *routerBatch) receive(fd int, b []byte, slot int) (int, error) {
	n := min(len(q.messages), len(b)/slot)
	if n == 0 {
		return 0, unix.EINVAL
	}
	if !q.single {
		for i := range n {
			v := &q.vectors[i]
			v.Base = &b[i*slot+32]
			v.SetLen(slot - 32)
			q.messages[i] = routerMessage{header: unix.Msghdr{Iov: v, Iovlen: 1}}
		}
		count, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, uintptr(fd), uintptr(unsafe.Pointer(&q.messages[0])), uintptr(n), unix.MSG_TRUNC|unix.MSG_DONTWAIT, 0, 0)
		if errno == 0 {
			return int(count), nil
		}
		if errno != unix.ENOSYS && errno != unix.EPERM {
			return 0, errno
		}
		q.single = true
	}
	wire, _, err := unix.Recvfrom(fd, b[32:slot], unix.MSG_TRUNC)
	if err != nil {
		return 0, err
	}
	q.messages[0].length = uint32(wire)
	return 1, nil
}

func (d *linuxDevice) drain(b []byte, at time.Time) (int, error) {
	used := 0
	snap := openingSnap
	if d.modules != nil && d.modules.RouterIDS() {
		snap = idsSnap
	}
	slot := 32 + snap
	for len(b)-used >= slot {
		start := used
		count, err := d.batch.receive(d.fd, b[start:], slot)
		if err == unix.EAGAIN || err == unix.EINTR {
			break
		}
		if err != nil {
			return 0, err
		}
		if count == 0 {
			break
		}
		// Compact toward the front. A record never exceeds its slot,
		// so overlapping copies cannot overwrite an unread packet.
		for i := range count {
			wire := int(d.batch.messages[i].length)
			size := min(snap, wire)
			pos := start + i*slot + 32
			end := pos + size
			if size > openingSnap && !d.modules.RouterIDS() {
				size = openingSnap
			}
			data := b[pos : pos+size]
			if size > linuxSnap && !keepFrame(data, wire, d.modules) {
				size = linuxSnap
			}
			copy(b[used+32:], data[:size])
			length := routerRecord(b[used:], wire, size, at)
			clear(b[used+32+size : used+length])
			used += length
			// Clear only the bytes actually written outside the packed
			// record, never an entire unused jumbo slot per short frame.
			if used < end {
				clear(b[max(used, pos):end])
			}
		}
	}
	return used, nil
}
func (d *linuxDevice) readInto(b []byte) ([]byte, uint32, error) {
	poll := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(poll, 100)
	if err == unix.EINTR || err == nil && n == 0 {
		return b[:0], d.drops, nil
	}
	if err != nil {
		return nil, d.drops, err
	}
	if poll[0].Revents&unix.POLLIN == 0 {
		return nil, d.drops, errors.New("LAN capture unavailable")
	}
	used, err := d.drain(b, time.Now())
	if err != nil {
		return nil, d.drops, err
	}
	// Linux resets these counters on each successful read.
	stats, err := unix.GetsockoptTpacketStats(d.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return nil, d.drops, err
	}
	d.drops += stats.Drops
	return b[:used], d.drops, nil
}

// Avoid a second decode of bulk data by inspecting only IP and transport
// offsets needed for the scheduling decision. Decode still validates the frame.
func openingFrame(data []byte, wire int) bool { return keepFrame(data, wire, nil) }
func keepFrame(data []byte, wire int, pm routerEngines) bool {
	if pm != nil && pm.RouterIDS() {
		return true
	}
	if len(data) < 54 || wire > len(data) {
		return false
	}
	n := 14
	kind := binary.BigEndian.Uint16(data[12:])
	if kind == 0x8100 || kind == 0x88a8 {
		kind = binary.BigEndian.Uint16(data[16:])
		n += 4
	}
	var proto int
	switch kind {
	case 0x800:
		proto = int(data[n+9])
		if data[n]&15 < 5 || data[n+6]&0x3f != 0 || data[n+7] != 0 {
			return false
		}
		n += int(data[n]&15) * 4
	case 0x86dd:
		proto = int(data[n+6])
		n += 40
	default:
		return false
	}
	if len(data) < n+4 {
		return false
	}
	b := data[n:]
	if pm != nil {
		if pm.RouterHTTP() && proto == 6 && len(b) >= 20 {
			off := int(b[12]>>4) * 4
			if off >= 20 && len(b) >= off+7 && string(b[off:off+7]) == "HTTP/1." {
				return true
			}
		}
		if pm.RouterSampling() && (proto == 6 || proto == 17) {
			return true
		}
	}
	return capture.OpeningPayload(proto, int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:])), b)
}
