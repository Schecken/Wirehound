package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"wirehound/internal/appdb"
	"wirehound/internal/policy"
)

func publicIP(s string) bool {
	ip, e := netip.ParseAddr(s)
	return e == nil && ip.Zone() == "" && ip.Unmap().String() == s && publicEndpoint(ip)
}
func validEndpoints(p policy.EndpointRules) bool {
	if len(p.Services)+len(p.Labels)+len(p.Watch) > 128 || p.AdMinutes != 0 && (p.AdMinutes < 2 || p.AdMinutes > 10) {
		return false
	}
	if len(p.Budgets) > 16 {
		return false
	}
	for _, b := range p.Budgets {
		if !validDisplayName(b.Name) || len(b.Name) == 0 || len(b.Members) < 1 || len(b.Members) > 128 || b.MB < 1 || b.MB > 100000000 {
			return false
		}
		seen := map[string]bool{}
		for _, id := range b.Members {
			if seen[id] || !validDeviceKey(id) {
				return false
			}
			seen[id] = true
		}
	}
	for ip, name := range p.Services {
		if !publicIP(ip) || name == "" || name != strings.TrimSpace(name) || !validDisplayName(name) {
			return false
		}
	}
	for ip, name := range p.Labels {
		if !publicIP(ip) || !appdb.ValidDomain(name) {
			return false
		}
	}
	for name, on := range p.Watch {
		if !on || (!publicIP(name) && !appdb.ValidDomain(name)) {
			return false
		}
	}
	return true
}
func (h *server) applyEndpoints(p policy.EndpointRules) {
	h.endpoints = p
	// Keep stored settings visible in receive mode without enabling the
	// direct monitor's endpoint, ad or traffic budget alerts on NetFlow.
	if h.settings.ReceiverDataset != "" && h.settings.MonitorInterface == "" {
		return
	}
	if db, ok := h.data.(interface{ SetEndpoints(policy.EndpointRules) }); ok {
		db.SetEndpoints(p)
	}
}
func (h *server) loadEndpoints() {
	if h.settings.DataDir == "" {
		return
	}
	path := filepath.Join(h.settings.DataDir, "endpoints.json")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > adLimit {
		return
	}
	f, e := os.Open(path)
	if e != nil {
		return
	}
	defer f.Close()
	var p policy.EndpointRules
	b, e := io.ReadAll(io.LimitReader(f, adLimit+1))
	if e == nil && len(b) <= adLimit && json.Unmarshal(b, &p) == nil && validEndpoints(p) {
		h.applyEndpoints(p)
	}
}
func (h *server) endpointRules(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || h.settings.DataDir == "" || h.csrf == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf || r.URL.RawQuery != "" || r.Method != "GET" && r.Header.Get("Origin") != origin {
		fail(w, 403, "access", "Reload Settings.")
		return
	}
	h.ruleLock.Lock()
	defer h.ruleLock.Unlock()
	private := h.authenticated(r) && !(h.lan != nil && h.lan.plain && r.TLS == nil && r.Host == h.lan.host)
	visible := func() policy.EndpointRules {
		p := h.endpoints
		if !private {
			p.AdFields = false
		}
		return p
	}
	tag := func() string { b, _ := json.Marshal(visible()); return fmt.Sprintf("\"%x\"", sha256.Sum256(b)) }
	switch r.Method {
	case "GET":
	case "PUT":
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("If-Match") != tag() {
			fail(w, 412, "changed", "List changed. Reload before editing.")
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, adLimit))
		var p policy.EndpointRules
		if e != nil || json.Unmarshal(b, &p) != nil || !validEndpoints(p) {
			fail(w, 400, "invalid", "Use public IPs or exact domains. Limit 128 entries.")
			return
		}
		// Ordinary preference transfers and shared LAN viewers must not
		// opt a monitor into inspecting request fields.
		confirm := r.Header.Get("X-Wirehound-Ad-Fields")
		if !private {
			if p.AdFields || confirm != "" {
				fail(w, 403, "privacy", "Change readable field checks in the signed-in monitor settings.")
				return
			}
			p.AdFields = h.endpoints.AdFields
		}
		if p.AdFields != h.endpoints.AdFields && (h.settings.MonitorInterface == "" || confirm != "change") {
			fail(w, 403, "privacy", "Change readable field checks in the signed-in monitor settings.")
			return
		}
		if savePreferences(h.settings.DataDir, "endpoints.json", p) != nil {
			fail(w, 503, "storage", "Could not save preferences.")
			return
		}
		h.applyEndpoints(p)
	default:
		fail(w, 405, "method", "Unsupported method.")
		return
	}
	w.Header().Set("ETag", tag())
	reply(w, 200, visible())
}
