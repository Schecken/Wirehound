//go:build linux && wirehound_openwrt

package source

import (
	"bufio"
	"context"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Kernel counters can overlap any number of observed frames. Keep this
// independent lower bound out of the packet ledger and application totals.
type counterKey struct {
	client, peer, replySrc, replyDst netip.AddrPort
	udp                              bool
}
type counts struct{ up, down uint64 }
type snapshot map[counterKey]counts

func counterRow(line string, nets []netip.Prefix) (counterKey, counts, bool, bool) {
	var k counterKey
	var c counts
	hw := strings.Contains(line, "[HW_OFFLOAD]")
	if !hw && !strings.Contains(line, "[OFFLOAD]") {
		return k, c, false, false
	}
	f := strings.Fields(line)
	if len(f) < 5 || (f[2] != "tcp" && f[2] != "udp") {
		return k, c, false, false
	}
	k.udp = f[2] == "udp"
	var ends [4]netip.AddrPort
	var sizes [2]uint64
	n, m := 0, 0
	for i, s := range f {
		if strings.HasPrefix(s, "src=") {
			if n >= 4 || i+3 >= len(f) {
				return k, c, false, false
			}
			for j := 0; j < 2; j++ {
				name := []string{"src=", "dst="}[j]
				if !strings.HasPrefix(f[i+j], name) || !strings.HasPrefix(f[i+2+j], name[:1]+"port=") {
					return k, c, false, false
				}
				ip, err := netip.ParseAddr(f[i+j][4:])
				p, e := strconv.ParseUint(f[i+2+j][6:], 10, 16)
				if err != nil || e != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
					return k, c, false, false
				}
				ends[n] = netip.AddrPortFrom(ip.Unmap(), uint16(p))
				n++
			}
		}
		if strings.HasPrefix(s, "bytes=") {
			v, e := strconv.ParseUint(s[6:], 10, 64)
			if e != nil || m >= 2 || n != 2*(m+1) {
				return k, c, false, false
			}
			sizes[m] = v
			m++
		}
	}
	if n != 4 {
		return k, c, false, false
	}
	local := func(a netip.AddrPort) bool {
		for _, p := range nets {
			if p.Contains(a.Addr()) {
				return true
			}
		}
		return false
	}
	// Use the original source for outbound NAT and reply source for inbound DNAT.
	out, in := local(ends[0]), local(ends[2])
	if out == in {
		return k, c, false, false
	}
	k.client, k.peer, k.replySrc, k.replyDst = ends[0], ends[1], ends[2], ends[3]
	if in {
		sizes[0], sizes[1] = sizes[1], sizes[0]
	}
	return k, counts{sizes[0], sizes[1]}, hw, m == 2
}

func scanCounters(r io.Reader, nets []netip.Prefix, prior snapshot, prev OffloadStats) (snapshot, OffloadStats) {
	const limit = 2 << 20
	input := &io.LimitedReader{R: r, N: limit}
	sc := bufio.NewScanner(input)
	sc.Buffer(make([]byte, 2048), 4096)
	next := make(snapshot)
	stats := OffloadStats{State: "idle", Upload: prev.Upload, Download: prev.Download}
	rows := 0
	for sc.Scan() {
		rows++
		if rows > 8192 {
			stats.State = "limited"
			return nil, statsWithoutDelta(stats, prev)
		}
		k, v, hw, ok := counterRow(sc.Text(), nets)
		if !k.client.IsValid() {
			continue
		}
		if hw {
			stats.Hardware++
		} else {
			stats.Software++
		}
		if !ok {
			stats.Missing++
			continue
		}
		if _, dup := next[k]; dup || len(next) >= 2048 {
			stats.State = "limited"
			return nil, statsWithoutDelta(stats, prev)
		}
		next[k] = v
		before, found := prior[k]
		if !found || before.up > v.up || before.down > v.down {
			continue
		}
		stats.Compared++
		stats.Upload += v.up - before.up
		stats.Download += v.down - before.down
	}
	if sc.Err() != nil || input.N == 0 {
		stats.State = "limited"
		return nil, statsWithoutDelta(stats, prev)
	}
	if stats.Hardware+stats.Software > 0 {
		stats.State = "active"
	}
	return next, stats
}
func statsWithoutDelta(s, prev OffloadStats) OffloadStats {
	return OffloadStats{State: s.State, Upload: prev.Upload, Download: prev.Download}
}

// One read-only descriptor opened before dropping privileges. A slow proc
// read must never block the capture loop. Stop before closing the descriptor.
func (d *linuxDevice) startCounters(ctx context.Context, nets []netip.Prefix) (func() OffloadStats, func()) {
	f := d.counters
	if f == nil {
		return func() OffloadStats { return OffloadStats{State: "unavailable"} }, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	ch := make(chan OffloadStats, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		var seq uint64
		var prev snapshot
		var stats OffloadStats
		for {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				stats = OffloadStats{State: "unavailable", Upload: stats.Upload, Download: stats.Download}
				prev = nil
			} else {
				prev, stats = scanCounters(f, nets, prev, stats)
			}
			if stats.State == "idle" || stats.State == "unavailable" {
				if _, err := os.Stat("/sys/module/ecm"); err == nil {
					stats.State = "ecm"
				}
			}
			seq++
			stats.Sequence = seq
			select {
			case ch <- stats:
			case <-ctx.Done():
				return
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	latest := OffloadStats{State: "warming"}
	return func() OffloadStats {
		select {
		case latest = <-ch:
		default:
		}
		return latest
	}, func() { cancel(); <-done }
}
