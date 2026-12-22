package source

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type device struct {
	*os.File
	fd            int
	size          int
	buf           []byte
	full, sampled bool
	busyUntil     time.Time
	secondary     *device
	guest         bool
	drops         uint32
}

func OpenDevice(name string, uid, gid, snap int, appsOnly bool) (HeaderReader, error) {
	return OpenPair(name, "", uid, gid, snap, appsOnly)
}
func OpenPair(name, extra string, uid, gid, snap int, appsOnly bool) (HeaderReader, error) {
	d, err := openLocked(name, uid, gid, snap, appsOnly)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	if extra != "" {
		d.secondary, err = openLocked(extra, uid, gid, snap, appsOnly)
		if err != nil {
			return nil, err
		}
		if d.secondary.size != d.size {
			return nil, errors.New("BPF buffer mismatch")
		}
	}
	// Both descriptors must be read-only and locked before dropping privileges.
	if err = syscall.Setgroups([]int{gid}); err != nil {
		return nil, err
	}
	if err = syscall.Setgid(gid); err != nil {
		return nil, err
	}
	if err = syscall.Setuid(uid); err != nil {
		return nil, err
	}
	if os.Geteuid() != uid || os.Getuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return nil, errors.New("service identity mismatch")
	}
	ok = true
	return d, nil
}
func (d *device) Close() error {
	if d.secondary != nil {
		return errors.Join(d.File.Close(), d.secondary.Close())
	}
	return d.File.Close()
}
func (d *device) secondaryBlock() bool { return d.guest }
func openLocked(name string, uid, gid, snap int, appsOnly bool) (*device, error) {
	if snap < 96 || snap > 16384 || len(name) == 0 || len(name) >= 16 || uid <= 0 || gid <= 0 || uid > 2147483647 || gid > 2147483647 || os.Geteuid() != 0 {
		return nil, errors.New("monitor requires a named interface and non-root service UID and GID at privileged startup")
	}
	f, err := os.OpenFile("/dev/bpf", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			f.Close()
		}
	}()
	fd := int(f.Fd())
	if err = syscall.CheckBpfVersion(fd); err != nil {
		return nil, err
	}
	size, err := syscall.SetBpfBuflen(fd, 512<<10)
	if err != nil || size < 4096 || size > 512<<10 {
		return nil, errors.New("unsupported BPF buffer")
	}
	if err = syscall.SetBpfInterface(fd, name); err != nil {
		return nil, err
	}
	link, err := syscall.BpfDatalink(fd)
	if err != nil || link != 1 {
		return nil, errors.New("monitor requires an Ethernet LAN interface")
	}
	raw, err := bpf.Assemble(monitorFilter(snap, appsOnly))
	if err != nil {
		return nil, err
	}
	filter := make([]syscall.BpfInsn, len(raw))
	for i, ins := range raw {
		filter[i] = syscall.BpfInsn{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	if err = syscall.SetBpf(fd, filter); err != nil {
		return nil, err
	}
	if err = syscall.SetBpfImmediate(fd, 0); err != nil {
		return nil, err
	}
	if err = syscall.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	if err = unix.IoctlSetInt(fd, unix.BIOCLOCK, 0); err != nil {
		return nil, err
	}
	ready = true
	return &device{File: f, fd: fd, size: size, full: !appsOnly && snap == 16384, sampled: appsOnly && snap == 2048}, nil
}
func (d *device) sampledCapture() bool { return d.sampled }
func (d *device) fullCapture() bool    { return d.full }
func (d *device) blockSize() int       { return d.size }
func (d *device) ReadBlock() ([]byte, uint32, error) {
	if d.buf == nil {
		d.buf = make([]byte, d.size)
	}
	return d.readInto(d.buf)
}
func (d *device) readInto(buf []byte) ([]byte, uint32, error) {
	poll := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}}
	if d.secondary != nil {
		poll = append(poll, unix.PollFd{Fd: int32(d.secondary.fd), Events: unix.POLLIN})
	}
	// Rotate partial blocks sooner while capture is busy. Keep the
	// idle wake rate and system-wide BPF ceiling unchanged.
	timeout := 50
	if time.Now().Before(d.busyUntil) {
		timeout = 8
	}
	n, err := unix.Poll(poll, timeout)
	if err != nil && err != unix.EINTR {
		return nil, 0, err
	}
	if n > 0 && (poll[0].Revents&^unix.POLLIN != 0 || len(poll) > 1 && poll[1].Revents&^unix.POLLIN != 0) {
		return nil, 0, errors.New("capture device unavailable")
	}
	// Poll wakes early for full blocks. On timeout FreeBSD nonblocking
	// bpfread rotates a partial block or returns EAGAIN if idle. Avoid
	// waking both the reader and decoder for every individual packet.
	if d.secondary == nil {
		return d.readReady(buf)
	}
	// Rotate even on timeouts so a busy parent cannot starve a partial VLAN block.
	d.guest = !d.guest
	for i := 0; i < 2; i++ {
		next := d
		if d.guest {
			next = d.secondary
		}
		b, drop, e := next.readReady(buf)
		next.drops = drop
		if len(b) > 0 || e != nil || i == 1 {
			if next.busyUntil.After(d.busyUntil) {
				d.busyUntil = next.busyUntil
			}
			return b, d.drops + d.secondary.drops, e
		}
		d.guest = !d.guest
	}
	return nil, 0, errors.New("capture unavailable")
}
func (d *device) readReady(buf []byte) ([]byte, uint32, error) {
	size, err := unix.Read(d.fd, buf)
	if err == unix.EAGAIN || err == unix.EINTR {
		size = 0
	} else if err != nil {
		return nil, 0, err
	}
	if (d.full || d.sampled) && size >= d.size/8 {
		d.busyUntil = time.Now().Add(time.Second)
	}
	stats, err := syscall.BpfStats(d.fd)
	if err != nil {
		return nil, 0, err
	}
	return buf[:size], stats.Drop, nil
}
