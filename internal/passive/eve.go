package passive

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// EVE is an optional read-only view of recent Suricata metadata. It cannot
// submit traffic, alerts or raw packet data to the accounting store.
type EVE struct {
	current atomic.Pointer[map[eveKey]entry]
}
type eveKey struct {
	src, dst netip.AddrPort
	proto    int
}

func (e *EVE) Watch(ctx context.Context, path string) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		e.read(path, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (e *EVE) read(path string, now time.Time) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(st, info) {
		return
	}
	const limit = 1 << 20
	start := max(0, st.Size()-limit)
	b, err := io.ReadAll(io.NewSectionReader(f, start, limit))
	if err != nil {
		return
	}
	if start > 0 {
		_, b, _ = bytes.Cut(b, []byte{'\n'})
	}
	entries := map[eveKey]entry{}
	for len(b) > 0 && len(entries) < 2048 {
		var line []byte
		line, b, _ = bytes.Cut(b, []byte{'\n'})
		if len(line) > 32768 || !bytes.Contains(line, []byte("event_type")) {
			continue
		}
		var v struct {
			Timestamp string
			Event     string     `json:"event_type"`
			Src       netip.Addr `json:"src_ip"`
			Dst       netip.Addr `json:"dest_ip"`
			Sport     uint16     `json:"src_port"`
			Dport     uint16     `json:"dest_port"`
			Proto     string
			VLAN      []int
			TLS       struct{ SNI string }
			HTTP      struct{ Hostname string }
		}
		if json.Unmarshal(line, &v) != nil || len(v.VLAN) > 0 || !v.Src.IsValid() || !v.Dst.IsValid() || v.Sport == 0 || v.Dport == 0 {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, v.Timestamp)
		if err != nil {
			at, err = time.Parse("2006-01-02T15:04:05-0700", v.Timestamp)
		}
		if err != nil || at.After(now) || now.Sub(at) > time.Minute {
			continue
		}
		name := v.TLS.SNI
		if v.Event == "http" {
			name = v.HTTP.Hostname
		} else if v.Event != "tls" {
			continue
		}
		name = clean(name)
		if !strings.Contains(name, ".") {
			continue
		}
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		if v.Proto != "TCP" {
			continue
		}
		k := eveKey{netip.AddrPortFrom(v.Src, v.Sport), netip.AddrPortFrom(v.Dst, v.Dport), 6}
		if old, ok := entries[k]; ok && old.name != name {
			name = ""
		}
		entries[k] = entry{name, at.Add(time.Minute)}
	}
	e.current.Store(&entries)
}
func (e *EVE) lookup(client, peer netip.Addr, src, dst int, down bool, t time.Time) string {
	table := e.current.Load()
	if table == nil {
		return ""
	}
	if down {
		src, dst = dst, src
	}
	v := (*table)[eveKey{netip.AddrPortFrom(client, uint16(src)), netip.AddrPortFrom(peer, uint16(dst)), 6}]
	if t.Before(v.until) && !t.Before(v.until.Add(-time.Minute)) {
		return v.name
	}
	return ""
}
