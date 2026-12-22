//go:build linux && wirehound_openwrt

package source

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"testing"
	"time"
	"wirehound/internal/capture"
)

func TestRouterRecord(t *testing.T) {
	block := make([]byte, 512)
	pos := 0
	for _, length := range []int{61, 1514} {
		n := linuxRecord(block[pos:], length, time.Unix(100, 123000))
		h := block[pos:]
		if binary.LittleEndian.Uint32(h[16:]) != uint32(min(length, 96)) || binary.LittleEndian.Uint32(h[20:]) != uint32(length) || binary.LittleEndian.Uint64(h[8:]) != 123 || n%8 != 0 {
			t.Fatal(length)
		}
		pos += n
	}
	for _, args := range [][3]int{{0, 1, 96}, {1, 0, 96}, {1, 1, 2048}} {
		if _, e := OpenDevice("lo", args[0], args[1], args[2], false); e == nil {
			t.Fatal("unsafe mode")
		}
	}
}

func TestRouterIsolatedEthernet(t *testing.T) {
	if os.Getenv("WH_SYNTHETIC_VETH") != "1" {
		t.Skip("run packaging/openwrt/test-netns.sh")
	}
	d, err := openLAN("wh-test0")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	conn, err := net.Dial("udp4", "192.0.2.2:12345")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, size := range []int{32, 1200} {
		if _, err := conn.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	var lengths []int
	for i := 0; i < 10 && len(lengths) < 2; i++ {
		block, loss, e := d.ReadBlock()
		if e != nil || loss != 0 {
			t.Fatal(loss, e)
		}
		if e = walkBlock(block, func(f capture.Frame) {
			if f.DstPort == 12345 {
				if len(f.Data) != min(f.Original, linuxSnap) || f.IPBytes != f.Original-14 {
					t.Fatal("invalid frame", f.IPBytes, f.Original, len(f.Data))
				}
				lengths = append(lengths, f.IPBytes)
			}
		}); e != nil {
			t.Fatal(e)
		}
	}
	if len(lengths) != 2 || lengths[0] != 60 || lengths[1] != 1228 {
		t.Fatal(lengths)
	}
}

func TestRouterOpeningEthernet(t *testing.T) {
	if os.Getenv("WH_SYNTHETIC_VETH") != "1" {
		t.Skip("run packaging/openwrt/test-netns.sh")
	}
	d, err := openLAN("wh-test0")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	conn, err := net.Dial("udp4", "192.0.2.2:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 1200)
	payload[4] = 1
	for _, first := range []byte{0xc0, 0x40} {
		payload[0] = first
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	var lengths []int
	for i := 0; i < 10 && len(lengths) < 2; i++ {
		block, loss, e := d.ReadBlock()
		if e != nil || loss != 0 {
			t.Fatal(loss, e)
		}
		if e = walkBlock(block, func(f capture.Frame) {
			if f.DstPort == 443 {
				if f.IPBytes != 1228 {
					t.Fatal(f.IPBytes)
				}
				lengths = append(lengths, len(f.Data))
			}
		}); e != nil {
			t.Fatal(e)
		}
	}
	if len(lengths) != 2 || lengths[0] != 1242 || lengths[1] != linuxSnap {
		t.Fatal(lengths)
	}
}

type httpMode bool

func (h httpMode) RouterHTTP() bool   { return bool(h) }
func (httpMode) RouterSampling() bool { return false }
func TestSelectiveHTTP(t *testing.T) {
	data := make([]byte, 512)
	data[12] = 8
	data[14] = 0x45
	data[23] = 6
	data[46] = 0x50
	copy(data[54:], "HTTP/1.1 200 OK")
	if keepFrame(data, len(data), httpMode(false)) || !keepFrame(data, len(data), httpMode(true)) {
		t.Fatal("HTTP response gate")
	}
	data[54] = 22
	if keepFrame(data, len(data), httpMode(true)) {
		t.Fatal("non HTTP response retained")
	}
}
func (httpMode) RouterIDS() bool { return false }

func TestRouterBatchedDatagrams(t *testing.T) {
	for _, single := range []bool{false, true} {
		fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd[0])
		defer unix.Close(fd[1])
		d := linuxDevice{fd: fd[1]}
		d.batch.single = single
		// Cross multiple batches with short, full, and oversized datagrams.
		var frames [][]byte
		for i := 0; i < 41; i++ {
			p := bytes.Repeat([]byte{byte(i + 1)}, []int{61, 96, 1500, 2100}[i%4])
			frames = append(frames, p)
			if _, err := unix.Write(fd[0], p); err != nil {
				t.Fatal(err)
			}
		}
		b := make([]byte, d.blockSize())
		used, err := d.drain(b, time.Unix(99, 0))
		if err != nil {
			t.Fatal(err)
		}
		offset := 0
		for i, p := range frames {
			h := b[offset:]
			size := min(linuxSnap, len(p))
			if int(binary.LittleEndian.Uint32(h[16:])) != size || int(binary.LittleEndian.Uint32(h[20:])) != len(p) || !bytes.Equal(h[32:32+size], p[:size]) {
				t.Fatalf("frame %d single=%v", i, single)
			}
			offset += (32 + size + 7) &^ 7
		}
		if used != offset || !bytes.Equal(b[used:], make([]byte, len(b)-used)) {
			t.Fatal("uncleared trailing payload", used, offset)
		}
		if got, e := d.drain(b, time.Now()); got != 0 || e != nil {
			t.Fatal(got, e)
		}
	}
}

type testIDS struct{ httpMode }

func (testIDS) RouterIDS() bool { return true }

func TestRouterIDSCoalesced(t *testing.T) {
	for _, single := range []bool{false, true} {
		fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd[0])
		defer unix.Close(fd[1])
		d := linuxDevice{fd: fd[1], modules: testIDS{}}
		d.batch.single = single
		b := make([]byte, d.blockSize())
		lengths := []int{61, 8192, 4100, idsSnap + 1, 60, 16384, 2000}
		for i, n := range lengths {
			if _, err := unix.Write(fd[0], bytes.Repeat([]byte{byte(i + 1)}, n)); err != nil {
				t.Fatal(err)
			}
		}
		next := 0
		for next < len(lengths) {
			clear(b)
			n, err := d.drain(b, time.Now())
			if err != nil || n == 0 {
				t.Fatal(err, n)
			}
			off := 0
			for off < n {
				size := min(lengths[next], idsSnap)
				h := b[off:]
				if int(binary.LittleEndian.Uint32(h[16:])) != size || int(binary.LittleEndian.Uint32(h[20:])) != lengths[next] || !bytes.Equal(h[32:32+size], bytes.Repeat([]byte{byte(next + 1)}, size)) {
					t.Fatal(next)
				}
				off += (32 + size + 7) &^ 7
				next++
			}
			if off != n || !bytes.Equal(b[n:], make([]byte, len(b)-n)) {
				t.Fatal("unexpected trailing data")
			}
		}
		d.modules = nil
		if _, err := unix.Write(fd[0], bytes.Repeat([]byte{1}, 4096)); err != nil {
			t.Fatal(err)
		}
		clear(b)
		n, err := d.drain(b, time.Now())
		if err != nil || n != 32+linuxSnap || !bytes.Equal(b[n:], make([]byte, len(b)-n)) {
			t.Fatal("IDS disable", n, err)
		}
	}
}

func TestRouterReceiveBuffer(t *testing.T) {
	for info, want := range map[string]int{
		"": 1 << 20, "MemAvailable: 229375 kB": 1 << 20,
		"MemTotal: 999999 kB\nMemAvailable:   229376 kB\n": 4 << 20,
		"MemAvailable: -1 kB":                              1 << 20, "MemAvailable: 999999 bytes": 1 << 20,
	} {
		if got := routerReceiveBuffer(info); got != want {
			t.Errorf("%q got %d want %d", info, got, want)
		}
	}
}
