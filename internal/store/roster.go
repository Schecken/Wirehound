package store

import (
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
	"wirehound/internal/model"
)

type rosterID struct{ scope, ip string }

const rosterHintAge = 10 * time.Minute

// Keep observations separate from display hints. An unnamed minute must not
// erase a recent name or move the time at which it was actually observed.
type rosterEntry struct {
	host              model.LocalHost
	mac, name         string
	macSeen, nameSeen time.Time
}

func (e *rosterEntry) observe(h model.LocalHost) {
	if h.MixedHardware {
		*e = rosterEntry{host: h}
		return
	}
	e.host = h
	if h.LastSeen.Sub(e.nameSeen) >= rosterHintAge {
		e.name = ""
	}
	if h.MAC == "" {
		return
	}
	if h.MAC != e.mac {
		e.name = ""
	}
	e.mac, e.macSeen = h.MAC, h.LastSeen
	if h.Name != "" {
		mac, err := net.ParseMAC(h.MAC)
		if err == nil && len(mac) == 6 && mac[0]&1 == 0 && [6]byte(mac) != [6]byte{} {
			e.name, e.nameSeen = h.Name, h.LastSeen
		}
	}
}

type roster struct {
	sync.Mutex
	hosts   map[rosterID]rosterEntry
	dataset string
}

// Only committed live batches feed this bounded index. Never widen byte totals.
func (r *roster) remember(dataset string, batch map[rosterID]model.LocalHost) {
	r.Lock()
	defer r.Unlock()
	if r.dataset != dataset || r.hosts == nil {
		r.dataset = dataset
		r.hosts = make(map[rosterID]rosterEntry)
	}
	for k, h := range batch {
		old, ok := r.hosts[k]
		if ok && old.host.LastSeen.After(h.LastSeen) {
			continue
		}
		if !ok && len(r.hosts) >= 4096 {
			continue
		}
		old.observe(h)
		r.hosts[k] = old
	}
}

func (r *roster) merge(dataset string, now time.Time, offset int, out *model.LocalSnapshot, endpoint func(string) bool) {
	r.Lock()
	defer r.Unlock()
	if dataset != r.dataset {
		return
	}
	all := make(map[rosterID]model.LocalHost, len(r.hosts))
	for k, entry := range r.hosts {
		h := entry.host
		if !h.LastSeen.After(now.Add(-24 * time.Hour)) {
			delete(r.hosts, k)
			continue
		}
		if endpoint(k.ip) {
			all[k] = h
		}
	}
	for _, h := range out.Hosts {
		k := rosterID{h.Scope, h.Address}
		all[k] = h
		if old, ok := r.hosts[k]; ok && !old.host.LastSeen.After(h.LastSeen) {
			h.Active = false
			old.observe(h)
			r.hosts[k] = old
		}
	}
	// A bridge MAC can represent several addresses, even across host pages.
	recent := func(t time.Time) bool { return !t.After(now) && now.Sub(t) < rosterHintAge }
	counts := make(map[[2]string]int)
	for k, h := range all {
		mac := h.MAC
		if old, ok := r.hosts[k]; ok && mac == "" && recent(old.macSeen) {
			mac = old.mac
		}
		if mac != "" {
			counts[[2]string{h.Scope, mac}]++
		}
	}
	out.Hosts = out.Hosts[:0]
	for k, h := range all {
		if old, ok := r.hosts[k]; ok && !h.MixedHardware && !old.host.LastSeen.After(h.LastSeen) && h.Name == "" {
			if h.MAC == "" && recent(old.macSeen) {
				// An inferred MAC alone does not establish a device name.
				h.MAC = old.mac
			} else if h.MAC != "" && h.MAC == old.mac && recent(old.nameSeen) && counts[[2]string{h.Scope, h.MAC}] == 1 {
				h.Name = old.name
			}
		}
		out.Hosts = append(out.Hosts, h)
	}
	sort.Slice(out.Hosts, func(i, j int) bool {
		a, b := out.Hosts[i], out.Hosts[j]
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		x, _ := netip.ParseAddr(a.Address)
		y, _ := netip.ParseAddr(b.Address)
		return x.Less(y)
	})
	out.Hosts = out.Hosts[min(offset, len(out.Hosts)):]
	out.MoreHosts = len(out.Hosts) > model.HostPage
	out.Hosts = out.Hosts[:min(len(out.Hosts), model.HostPage)]
}
