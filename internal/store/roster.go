package store

import (
	"net/netip"
	"sort"
	"sync"
	"time"
	"wirehound/internal/model"
)

type rosterID struct{ scope, ip string }
type roster struct {
	sync.Mutex
	hosts   map[rosterID]model.LocalHost
	dataset string
}

// Only committed live batches feed this bounded index. Never widen byte totals.
func (r *roster) remember(dataset string, batch map[rosterID]model.LocalHost) {
	r.Lock()
	defer r.Unlock()
	if r.dataset != dataset || r.hosts == nil {
		r.dataset = dataset
		r.hosts = make(map[rosterID]model.LocalHost)
	}
	for k, h := range batch {
		old, ok := r.hosts[k]
		if ok && old.LastSeen.After(h.LastSeen) {
			continue
		}
		if !ok && len(r.hosts) >= 4096 {
			continue
		}
		if h.MAC == "" && h.LastSeen.Sub(old.LastSeen) < 10*time.Minute {
			h.MAC = old.MAC
		}
		if old.MAC == h.MAC && h.Name == "" {
			h.Name = old.Name
		}
		r.hosts[k] = h
	}
}
func (r *roster) merge(dataset string, now time.Time, offset int, out *model.LocalSnapshot, endpoint func(string) bool) {
	r.Lock()
	defer r.Unlock()
	if dataset != r.dataset {
		return
	}
	all := make(map[rosterID]model.LocalHost, len(r.hosts))
	for k, h := range r.hosts {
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
		if old, ok := r.hosts[k]; ok && h.MAC == "" && now.Sub(old.LastSeen) < 10*time.Minute {
			h.MAC = old.MAC
			if h.Name == "" {
				h.Name = old.Name
			}
		}
		all[k] = h
		if old, ok := r.hosts[k]; ok && !old.LastSeen.After(h.LastSeen) {
			h.Active = false
			r.hosts[k] = h
		}
	}
	out.Hosts = out.Hosts[:0]
	for _, h := range all {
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
