package httpapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/learn"
	"wirehound/internal/model"
	"wirehound/internal/passive"
)

func (h *server) local(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	reader, ok := h.data.(interface {
		Local(context.Context, model.LocalQuery) (model.LocalSnapshot, error)
	})
	if !ok {
		fail(w, 503, "storage", "Local view unavailable.")
		return
	}
	invalid := func() { fail(w, 400, "filter", "Check the dataset, scope, address, time range and page.") }
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		invalid()
		return
	}
	q := model.LocalQuery{Focus: v.Get("focus"), Zone: v.Get("zone")}
	if v.Has("layout") {
		q.Layout = v.Get("layout")
		if len(v["layout"]) != 1 || (q.Layout != "devices" && q.Layout != "services" && q.Layout != "wires" && q.Layout != "flows") {
			invalid()
			return
		}
		v.Del("layout")
	}
	q.Inspect = h.settings.Inspect() && ctx.Value(viewerKey{}) != true
	if v.Has("remote") {
		if len(v["remote"]) != 1 || v.Get("remote") != "1" {
			invalid()
			return
		}
		q.RemoteOnly = true
		v.Del("remote")
	}
	if v.Has("focus") || v.Has("zone") {
		ip, e := netip.ParseAddr(q.Focus)
		if e != nil || ip.Zone() != "" || len(v["focus"]) != 1 || len(v["zone"]) != 1 || !model.ValidID(q.Zone) {
			invalid()
			return
		}
		q.Focus = ip.String()
		v.Del("focus")
		v.Del("zone")
	}
	if v.Has("peer") {
		ip, e := netip.ParseAddr(v.Get("peer"))
		if e != nil || ip.Zone() != "" || len(v["peer"]) != 1 || q.Focus == "" {
			invalid()
			return
		}
		q.Peer = ip.String()
		v.Del("peer")
	}
	for k, p := range map[string]*int{"peers": &q.PeerOffset, "hosts": &q.HostOffset, "flows": &q.FlowOffset} {
		if !v.Has(k) {
			continue
		}
		n, e := strconv.Atoi(v.Get(k))
		if e != nil || len(v[k]) != 1 || n < 0 || n > 100000 {
			invalid()
			return
		}
		*p = n
		v.Del(k)
	}
	wantProfile := v.Has("profile")
	if wantProfile {
		if len(v["profile"]) != 1 || v.Get("profile") != "1" {
			invalid()
			return
		}
		v.Del("profile")
	}
	q.Filter, err = h.networkFilters(v, false)
	if err != nil {
		invalid()
		return
	}
	now := h.now().UTC()
	live := q.Dataset == h.settings.ReceiverDataset && q.To == nil
	if live && q.From == nil {
		if q.Layout == "wires" && !q.RemoteOnly && q.Filter == (model.Filter{Dataset: q.Dataset}) {
			q.DiagramAt = now
		}
		from := now.Add(-time.Minute)
		q.From = &from
	}
	if wantProfile {
		if q.To != nil {
			q.ProfileEnd = *q.To
		} else if live {
			q.ProfileEnd = now
		}
	}
	out, err := reader.Local(ctx, q)
	switch {
	case errors.Is(err, model.ErrDataset):
		fail(w, 404, "dataset", "Dataset unavailable.")
		return
	case errors.Is(err, model.ErrExpired):
		fail(w, 410, "expired", "Selected history expired.")
		return
	case err != nil:
		fail(w, 503, "storage", "Local view unavailable. Try a shorter interval.")
		return
	}
	out.AsOf = now
	out.Live = live
	// Shared hardware identifiers (bridges and guests) cannot identify an endpoint.
	devices := h.sharedDevices(q.Dataset)
	labelFlows(q.Dataset, out.Flows, devices)
	counts := make(map[[2]string]int)
	for i := range out.Hosts {
		host := &out.Hosts[i]
		if mac, err := net.ParseMAC(host.MAC); err == nil {
			host.MAC = mac.String()
		}
		counts[[2]string{host.Scope, host.MAC}]++
	}
	for i := range out.Hosts {
		host := &out.Hosts[i]
		if counts[[2]string{host.Scope, host.MAC}] > 1 {
			host.MAC = ""
			// A shared bridge's manufacturer cannot name its guests.
			host.Manufacturer = ""
		}
		if q.Dataset == h.settings.ReceiverDataset {
			addr, err := netip.ParseAddr(host.Address)
			if err == nil {
				best := -1
				for _, p := range h.settings.LocalNetworks {
					if p.Bits() > best && p.Contains(addr) {
						host.Subnet = p.Masked().String()
						best = p.Bits()
					}
				}
				if g := h.settings.GuestPrefix; g.Contains(addr) {
					host.Subnet = g.Masked().String()
				}
			}
		}
		h.applyIcon(q.Dataset, host)
		if reader, ok := h.data.(interface {
			SeenApps(string, string, string) []string
		}); live && ok {
			host.RecentApps = reader.SeenApps(q.Dataset, host.Scope, host.Address)
			if host.Icon == "device" && !host.Manual && !host.MixedHardware {
				for _, app := range host.RecentApps {
					if app == "PlayStation" {
						host.Icon = "console"
						host.Evidence = "Possible console · PlayStation traffic"
						if host.Manufacturer != "" {
							host.Evidence += " · MAC vendor · " + host.Manufacturer
						}
						break
					}
				}
			}
		}
		if name := devices[host.AddressKey].Name; name != "" {
			host.Alias = name
		}
		if live {
			h.rememberDevice(host.IconKey, host.Address)
		}
		age := now.Sub(host.LastSeen)
		host.Active = host.Active && live && age >= 0 && age < 10*time.Second
	}
	if h.learner != nil {
		learner := h.learner.Model()
		if q.Dataset != h.settings.ReceiverDataset || h.settings.MonitorInterface == "" {
			learner = nil
		}
		for i, f := range out.Flows {
			if learner != nil && !f.Summary && f.Port != nil && (f.Category == "" || f.Category == "Unknown") && f.Evidence == "Unknown" {
				if c := learner.Lookup(learn.Shape(f.Protocol, f.Direction, int(*f.Port), f.Bytes, f.Packets)); c != "" {
					out.Flows[i].Activity = "Learn estimate · " + c + " · packet size, count and direction"
				}
			}
		}
	}
	if m, ok := h.settings.Plugins.(interface{ Applications() *passive.Applications }); ok {
		if a := m.Applications(); a != nil && a.Database != nil {
			decorate := func(u *model.LocalUsage) {
				if u == nil {
					return
				}
				for i, s := range u.Sites {
					if r, custom := a.Database.Match(s.Domain); custom && s.Service == r.Service {
						u.Sites[i].Icon = r.Icon
					}
				}
				for i, g := range u.Gaps {
					if ip, e := netip.ParseAddr(g.Destination); e == nil {
						u.Gaps[i].Provider = appdb.Provider(ip)
					}
				}
			}
			decorate(out.Usage)
			for _, v := range out.Hosts {
				decorate(v.Usage)
			}
			for i, f := range out.Flows {
				if f.Direction == "internal" {
					continue
				}
				remote := f.To
				if f.Direction == "download" {
					remote = f.From
				}
				ip, _ := netip.ParseAddr(remote)
				out.Flows[i].Provider = appdb.Provider(ip)
				if f.Evidence == "Unknown" && out.Flows[i].Provider != "" {
					out.Flows[i].Evidence = "Provider only"
				}
			}
		}
	}
	reply(w, 200, out)
}

func (h *server) inspector(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	v, err := url.ParseQuery(r.URL.RawQuery)
	span := v.Get("span")
	fixed := span == "window" || span == "apps"
	q := model.LocalQuery{Focus: v.Get("focus"), Zone: v.Get("zone")}
	invalid := func() {
		fail(w, 400, "range", "Choose a live dataset, a supported interval and an optional scoped device.")
	}
	if err != nil || len(v["span"]) != 1 || (span != "hour" && span != "day" && span != "week" && span != "month" && !fixed) {
		invalid()
		return
	}
	// The dashboard pins its preview and detail to the same closed bucket.
	// Only recent boundaries are accepted so arbitrary dates cannot churn the cache.
	now := h.now().UTC()
	if v.Has("closed") {
		if fixed || len(v["closed"]) != 1 {
			invalid()
			return
		}
		step := time.Minute
		if span != "hour" {
			step = 5 * time.Minute
		}
		edge := now.Truncate(step)
		if raw := v.Get("closed"); raw != "latest" {
			stamp, e := strconv.ParseInt(raw, 10, 64)
			t := time.Unix(stamp, 0).UTC()
			if e != nil || t.After(edge) || t.Before(edge.Add(-2*step)) || !t.Equal(t.Truncate(step)) {
				invalid()
				return
			}
			edge = t
		}
		now = edge.Add(-time.Nanosecond)
		w.Header().Set("X-Wirehound-Closed", strconv.FormatInt(edge.Unix(), 10))
		v.Del("closed")
	}
	if v.Has("summary") {
		if len(v) != 3 || len(v["summary"]) != 1 || v.Get("summary") != "1" || len(v["dataset"]) != 1 || v.Get("dataset") == "" || v.Get("dataset") != h.settings.ReceiverDataset || fixed {
			invalid()
			return
		}
		reader, ok := h.data.(interface {
			NetworkHistory(context.Context, string, time.Time, string) (model.InspectorHistory, error)
		})
		if !ok {
			fail(w, 503, "storage", "History unavailable.")
			return
		}
		result, e := reader.NetworkHistory(ctx, v.Get("dataset"), now, span)
		if e != nil {
			fail(w, 503, "storage", "History unavailable.")
			return
		}
		reply(w, 200, result)
		return
	}
	if v.Has("focus") || v.Has("zone") {
		ip, e := netip.ParseAddr(q.Focus)
		if e != nil || ip.Zone() != "" || len(v["focus"]) != 1 || len(v["zone"]) != 1 || !model.ValidID(q.Zone) {
			invalid()
			return
		}
		q.Focus = ip.String()
	}
	v.Del("focus")
	v.Del("zone")
	v.Del("span")
	if span == "window" && v.Has("peer") {
		ip, e := netip.ParseAddr(v.Get("peer"))
		if e != nil || ip.Zone() != "" || len(v["peer"]) != 1 || q.Focus == "" {
			invalid()
			return
		}
		q.Peer = ip.String()
		v.Del("peer")
	}
	q.Filter, err = h.networkFilters(v, false)
	if err != nil || q.Dataset == "" || q.Dataset != h.settings.ReceiverDataset || !fixed && (q.From != nil || q.To != nil) || fixed && (q.From == nil || q.To == nil || q.To.Sub(*q.From) > 30*24*time.Hour || q.To.Sub(*q.From)%time.Minute != 0) {
		invalid()
		return
	}
	reader, ok := h.data.(interface {
		Inspector(context.Context, model.LocalQuery, string, time.Time) (model.InspectorHistory, error)
	})
	if !ok {
		fail(w, 503, "storage", "History unavailable.")
		return
	}
	result, err := reader.Inspector(ctx, q, span, now)
	if err != nil {
		fail(w, 503, "storage", "History unavailable. Try a shorter period.")
		return
	}
	if result.Pending {
		reply(w, 202, result)
		return
	}
	if len(result.Connections) > 0 {
		// Inspector responses share the scan cache. Apply mutable display labels on a private copy.
		result.Connections = append([]model.LocalFlow{}, result.Connections...)
		labelFlows(q.Dataset, result.Connections, h.sharedDevices(q.Dataset))
		for i := range result.Connections {
			f := &result.Connections[i]
			if f.Domain == "" && f.Service == "" {
				if ip, e := netip.ParseAddr(f.To); e == nil {
					f.Provider = appdb.Provider(ip)
				}
			}
		}
	}
	reply(w, 200, result)
}

func labelFlows(id string, flows []model.LocalFlow, devices map[string]displayChoice) {
	for i := range flows {
		f := &flows[i]
		f.FromName = devices[model.AddressKey(id, f.Scope, f.From)].Name
		f.ToName = devices[model.AddressKey(id, f.Scope, f.To)].Name
	}
}
