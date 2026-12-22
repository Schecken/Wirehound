package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/model"
	"wirehound/internal/passive"
)

func (h *server) endpoint(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	q := model.EndpointQuery{Dataset: v.Get("dataset"), Peer: v.Get("peer"), Scope: v.Get("scope"), Client: v.Get("client")}
	ip, e := netip.ParseAddr(q.Peer)
	valid := e == nil && ip.Zone() == "" && ip.IsGlobalUnicast() && model.ValidID(q.Dataset) && (q.Scope == "" || model.ValidID(q.Scope))
	if q.Client != "" {
		a, err := netip.ParseAddr(q.Client)
		valid = valid && err == nil && a.Zone() == ""
		q.Client = a.String()
	}
	if v.Has("at") {
		q.At, e = model.Time(v.Get("at"))
		valid = valid && e == nil
	}
	for k, a := range v {
		if len(a) != 1 || !(k == "dataset" || k == "peer" || k == "client" || k == "scope" || k == "at") {
			valid = false
		}
	}
	if !valid {
		fail(w, 400, "endpoint", "Select a single IP address and time.")
		return
	}
	q.Peer = ip.String()
	reader, ok := h.data.(interface {
		Endpoint(context.Context, model.EndpointQuery, time.Time) (model.EndpointReport, error)
	})
	if !ok {
		fail(w, 409, "endpoint", "Endpoint history unavailable.")
		return
	}
	report, err := reader.Endpoint(ctx, q, h.now())
	if err != nil {
		fail(w, 503, "endpoint", "Could not read saved context.")
		return
	}
	report.Operator = appdb.Provider(ip)
	report.Reputation = h.endpointReputation(ip)
	if manager, ok := h.settings.Plugins.(interface{ Applications() *passive.Applications }); ok {
		if a := manager.Applications(); a != nil && a.Database != nil {
			for _, list := range [][]model.EndpointClue{report.Nearby, report.History} {
				for i, c := range list {
					if c.Domain != "" && c.Service == "" {
						rule, _ := a.Database.Match(c.Domain)
						list[i].Service = rule.Service
					}
				}
			}
		}
	}
	if publicEndpoint(ip) && report.Seen && h.configure(r) && h.settings.Admin() {
		key := model.AddressKey(q.Dataset, "remote", q.Peer)
		h.mu.Lock()
		if h.remoteIPs == nil || len(h.remoteIPs) >= 256 {
			h.remoteIPs = map[string]netip.Addr{}
		}
		h.remoteIPs[key] = ip
		h.mu.Unlock()
		report.LookupKey = key
	}
	reply(w, 200, report)
}

func (h *server) endpointReputation(ip netip.Addr) string {
	feed := h.reputation.current.Load()
	switch {
	case !ip.Is4():
		return "IPv4 list only"
	case feed == nil || feed.networks == nil:
		return "No local threat list"
	case feed.matches(ip.String()):
		return "Spamhaus DROP match · review this network"
	default:
		return "No match in local Spamhaus DROP list"
	}
}

func publicEndpoint(a netip.Addr) bool {
	return a == a.Unmap() && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// Never resolve automatically. Only a recently displayed observed peer may
// be submitted, and the request can only ask for its reverse DNS record.
func (h *server) remotePTR(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-Lookup") != "confirm-public-ptr" || h.csrf == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "lookup", "Confirm this lookup in the dashboard.")
		return
	}
	h.mu.Lock()
	ip, ok := h.remoteIPs[r.Header.Get("X-Wirehound-Endpoint")]
	if !ok || !publicEndpoint(ip) || h.now().Before(h.nextPTR) {
		h.mu.Unlock()
		fail(w, 429, "lookup", "Reopen the endpoint or wait a moment.")
		return
	}
	h.nextPTR = h.now().Add(3 * time.Second)
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		fail(w, 404, "lookup", "No reverse DNS name returned.")
		return
	}
	reply(w, 200, strings.TrimSuffix(names[0], "."))
}
