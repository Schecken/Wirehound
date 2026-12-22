// Package ndpi runs bounded offline classification outside the accounting path.
package ndpi

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/config"
)

func Supported() bool {
	return config.Router && runtime.GOARCH == "arm64" || runtime.GOOS == "freebsd" && runtime.GOARCH == "amd64"
}

type tuple struct {
	a, b     netip.AddrPort
	protocol int
}

func key(a, b netip.AddrPort, p int) tuple {
	if b.Compare(a) < 0 {
		a, b = b, a
	}
	return tuple{a, b, p}
}

type record struct {
	generation uint64
	label      string
	expires    time.Time
}
type sample struct {
	generation uint64
	k          tuple
	data       []byte
	wire       int
	at         time.Time
}
type Worker struct {
	generation                                uint64
	pending                                   map[tuple]record
	queue                                     chan sample
	results                                   chan map[tuple]record
	cache                                     map[tuple]record
	attempts                                  map[tuple]int
	next                                      time.Time
	cancel                                    context.CancelFunc
	done                                      chan struct{}
	batches, labels, failed                   atomic.Uint64
	full, tracked, waiting, repeats, emptyTCP atomic.Uint64
}

func Start(dir string) *Worker {
	ctx, cancel := context.WithCancel(context.Background())
	w := &Worker{pending: make(map[tuple]record), queue: make(chan sample, 384), results: make(chan map[tuple]record, 1), cache: make(map[tuple]record), attempts: make(map[tuple]int), done: make(chan struct{}), cancel: cancel}
	go w.run(ctx, dir)
	return w
}
func (w *Worker) Close() { w.cancel(); <-w.done }
func (w *Worker) Status() string {
	full, tracked, waiting := w.full.Load(), w.tracked.Load(), w.waiting.Load()
	return fmt.Sprintf("Enabled · %d samples processed · %d classifications · %d failed batches · %d skipped (queue %d, flow limit %d, pending limit %d) · %d repeats limited · %d empty TCP packets filtered", w.batches.Load(), w.labels.Load(), w.failed.Load(), full+tracked+waiting, full, tracked, waiting, w.repeats.Load(), w.emptyTCP.Load())
}

// Sample is called by the single capture loop. Never retain BPF-backed slices.
func (w *Worker) Sample(f capture.Frame, at time.Time) string {
	if !f.HasPorts || f.Tagged || f.Fragment || f.Protocol != 6 && f.Protocol != 17 {
		return ""
	}
	k := key(netip.AddrPortFrom(f.Src, uint16(f.SrcPort)), netip.AddrPortFrom(f.Dst, uint16(f.DstPort)), f.Protocol)
	select {
	case results := <-w.results:
		for id, v := range results {
			if token, ok := w.pending[id]; ok && token.generation == v.generation && at.Before(token.expires) && at.Before(v.expires) && len(w.cache) < 4096 {
				delete(w.pending, id)
				w.cache[id] = v
			}
		}
	default:
	}
	if !at.Before(w.next) {
		clear(w.attempts)
		for id, v := range w.pending {
			if !at.Before(v.expires) {
				delete(w.pending, id)
			}
		}
		for id, v := range w.cache {
			if !at.Before(v.expires) {
				delete(w.cache, id)
			}
		}
		w.next = at.Add(5 * time.Second)
	}
	empty := false
	if f.Protocol == 6 {
		if b, ok := f.Transport(); ok && len(b) > 13 {
			// Use the IP length, excluding link padding. Truncated captures do
			// not expose a complete transport slice and stay eligible.
			header := int(b[12]>>4) * 4
			empty = header >= 20 && len(b) == header
			flags := b[13]
			if flags&0x12 == 2 || flags&5 != 0 {
				old := w.cache[k]
				delete(w.cache, k)
				delete(w.pending, k)
				delete(w.attempts, k)
				if flags&5 != 0 {
					if at.Before(old.expires) {
						return old.label
					}
					return ""
				}
			}
		}
	}
	if v, ok := w.cache[k]; ok && at.Before(v.expires) {
		if v.expires.Sub(at) < 60*time.Second {
			v.expires = at.Add(90 * time.Second)
			w.cache[k] = v
		}
		return v.label
	}
	// Always process TCP lifetime changes and cache hits before filtering.
	if empty {
		w.emptyTCP.Add(1)
		return ""
	}
	count := w.attempts[k]
	if count >= 6 {
		return ""
	}
	// Leave room for new flows as the single batch fills. A repeat is
	// eligible again after the reader drains the queue.
	used, limit := len(w.queue), cap(w.queue)
	// Let a delayed hello through repeat throttling, but always leave the
	// final eighth of the same bounded queue for first observations.
	if count > 0 && (used*4 >= limit*3 || count >= 3 && used*2 >= limit) {
		body, _ := f.Transport()
		if used*8 >= limit*7 || count >= 4 || f.SrcPort == 53 || f.DstPort == 53 || !capture.OpeningPayload(f.Protocol, f.SrcPort, f.DstPort, body) {
			w.repeats.Add(1)
			return ""
		}
	}
	if used == limit {
		w.full.Add(1)
		return ""
	}
	if count == 0 && len(w.attempts) >= 384 {
		w.tracked.Add(1)
		return ""
	}
	token, exists := w.pending[k]
	if !exists {
		if len(w.pending) >= 1536 {
			w.waiting.Add(1)
			return ""
		}
		w.generation++
		token = record{generation: w.generation, expires: at.Add(15 * time.Second)}
		w.pending[k] = token
	}
	w.attempts[k] = count + 1
	w.queue <- sample{token.generation, k, bytes.Clone(f.Data[:min(len(f.Data), 2048)]), f.Original, at}
	return ""
}
func (w *Worker) run(ctx context.Context, dir string) {
	defer close(w.done)
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			n := len(w.queue)
			if n == 0 {
				continue
			}
			batch := make([]sample, n)
			for i := range batch {
				batch[i] = <-w.queue
			}
			results, err := classify(ctx, dir, batch)
			if err != nil {
				w.failed.Add(1)
				continue
			}
			w.batches.Add(uint64(n))
			w.labels.Add(uint64(len(results)))
			select {
			case w.results <- results:
			case <-ctx.Done():
				return
			}
		}
	}
}

type limited struct{ buf bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if len(p)+l.buf.Len() > 2<<20 {
		return 0, fmt.Errorf("reader output limit")
	}
	return l.buf.Write(p)
}
func classify(parent context.Context, dir string, batch []sample) (map[tuple]record, error) {
	var buf bytes.Buffer
	put := func(n uint32) { buf.Write(binary.LittleEndian.AppendUint32(nil, n)) }
	put(0xa1b2c3d4)
	put(0x00040002)
	put(0)
	put(0)
	put(65535)
	put(1)
	allowed := make(map[tuple]time.Time)
	// Multiple TCP lifetimes in one classifier batch must never share a label.
	generations := make(map[tuple]uint64)
	for _, s := range batch {
		if id, ok := generations[s.k]; ok && id != s.generation {
			generations[s.k] = 0
		} else {
			generations[s.k] = s.generation
		}
	}
	for _, s := range batch {
		if generations[s.k] == 0 {
			continue
		}
		put(uint32(s.at.Unix()))
		put(uint32(s.at.Nanosecond() / 1000))
		put(uint32(len(s.data)))
		put(uint32(s.wire))
		buf.Write(s.data)
		allowed[s.k] = s.at
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "ndpiReader"), "-i", "/dev/stdin", "-C", "/dev/stderr", "-q", "-d")
	if config.Router {
		cmd = exec.CommandContext(ctx, filepath.Join(dir, "ld-linux-aarch64.so.1"), cmd.Args...)
	}
	cmd.Dir = dir
	cmd.Env = []string{"LD_LIBRARY_PATH=" + dir, "TZ=UTC"}
	var out limited
	// ndpiReader also prints a human report on stdout, even with -q.
	// Separate the CSV stream so differently buffered writes cannot
	// splice report text into records. Leave stdout on the null device.
	cmd.Stderr = &out
	cmd.Stdin = &buf
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	results, err := parse(out.buf.String(), allowed)
	for k, v := range results {
		v.generation = generations[k]
		results[k] = v
	}
	return results, err
}

var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+.-]{0,62}$`)

func parse(data string, allowed map[tuple]time.Time) (map[tuple]record, error) {
	result := make(map[tuple]record)
	sep := "|"
	if strings.HasPrefix(data, "#flow_id,protocol,") && strings.Contains(data, "src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto,") {
		sep = ","
	} else if !strings.Contains(data, "src_ip|src_port|dst_ip|dst_port|ndpi_proto_num|ndpi_proto|") {
		return nil, fmt.Errorf("unexpected classification output")
	}
	for _, line := range strings.Split(data, "\n") {
		c := strings.SplitN(line, sep, 12)
		if len(c) != 12 {
			continue
		}
		a, e1 := netip.ParseAddr(c[5])
		b, e2 := netip.ParseAddr(c[7])
		x, e3 := strconv.ParseUint(c[6], 10, 16)
		y, e4 := strconv.ParseUint(c[8], 10, 16)
		p, e5 := strconv.Atoi(c[1])
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
			continue
		}
		k := key(netip.AddrPortFrom(a, uint16(x)), netip.AddrPortFrom(b, uint16(y)), p)
		t, ok := allowed[k]
		if !ok {
			continue
		}
		name := c[10]
		if !label.MatchString(name) {
			continue
		}
		if strings.HasPrefix(name, "DNS.") {
			name = "DNS"
		}
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		switch name {
		case "", "Unknown", "TCP", "UDP", "TLS", "QUIC", "HTTP", "HTTPS":
			continue
		}
		result[k] = record{label: name, expires: t.Add(90 * time.Second)}
	}
	return result, nil
}
