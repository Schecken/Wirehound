package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Only reverse-resolve previously displayed LAN devices. Never use a public
// fallback or pass an operator-supplied address to DNS.
func (h *server) hostname(w http.ResponseWriter, r *http.Request) {
	method := r.Header.Get("X-Wirehound-Lookup")
	if method != "PTR" && method != "mDNS" {
		fail(w, 403, "hostname", "Select a device.")
		return
	}
	h.mu.Lock()
	next := &h.nextPTR
	if method == "mDNS" {
		next = &h.nextMDNS
	}
	addr := h.devices[r.URL.Query().Get("key")]
	if !addr.IsPrivate() || !addr.Is4() {
		h.mu.Unlock()
		fail(w, 409, "hostname", "Refresh the live diagram and select a private IPv4 device.")
		return
	}
	if method == "mDNS" && !h.directTarget(addr) {
		h.mu.Unlock()
		fail(w, 403, "hostname", "Direct requests require a device on a monitored LAN.")
		return
	}
	now := h.now()
	if now.Before(*next) {
		h.mu.Unlock()
		w.Header().Set("Retry-After", "2")
		fail(w, 429, "hostname", "Wait two seconds before retrying.")
		return
	}
	*next = now.Add(2 * time.Second)
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	if method == "mDNS" {
		if name := askName(ctx, addr); name != "" {
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(name))
			return
		}
		fail(w, 404, "hostname", "No single usable name in the device response.")
		return
	}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:53")
	}}
	names, err := resolver.LookupAddr(ctx, addr.String())
	var dnsError *net.DNSError
	if err != nil && !(errors.As(err, &dnsError) && dnsError.IsNotFound) {
		fail(w, 503, "hostname", "Local DNS is unavailable.")
		return
	}
	if err == nil && len(names) == 1 {
		name := strings.TrimSuffix(names[0], ".")
		if name != "" && validDisplayName(name) {
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(name))
			return
		}
	}
	fail(w, 404, "hostname", "No single local hostname.")
}
func (h *server) rememberDevice(key, addr string) {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() || !a.IsPrivate() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devices == nil || len(h.devices) >= 1024 {
		h.devices = map[string]netip.Addr{}
	}
	h.devices[key] = a
}

// Restrict active queries to a known host on the monitored LAN, excluding
// network and broadcast addresses. Use a connected UDP socket, never multicast.
func (h *server) directTarget(a netip.Addr) bool {
	if !a.Is4() || !a.IsPrivate() {
		return false
	}
	for _, p := range append(h.settings.LocalNetworks[:len(h.settings.LocalNetworks):len(h.settings.LocalNetworks)], h.settings.GuestPrefix) {
		if !p.Contains(a) {
			continue
		}
		v := a.As4()
		last := v
		for bit := p.Bits(); bit < 32; bit++ {
			last[bit/8] |= 1 << (7 - bit%8)
		}
		if p.Masked().Addr() == a || last == v {
			return false
		}
		return true
	}
	return false
}
func askName(ctx context.Context, a netip.Addr) string {
	v := a.As4()
	q := dnsmessage.MustNewName(fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", v[3], v[2], v[1], v[0]))
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: q, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}}}
	packet, err := m.Pack()
	if err != nil {
		return ""
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "udp4", net.JoinHostPort(a.String(), "5353"))
	if err != nil {
		return ""
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return ""
	}
	if _, err = c.Write(packet); err != nil {
		return ""
	}
	var buf [1500]byte
	n, err := c.Read(buf[:])
	if err != nil {
		return ""
	}
	return oneLocalName(buf[:n], q)
}
func oneLocalName(packet []byte, q dnsmessage.Name) string {
	var m dnsmessage.Message
	if m.Unpack(packet) != nil || !m.Response || m.Truncated || m.RCode != dnsmessage.RCodeSuccess {
		return ""
	}
	found := ""
	for _, rr := range m.Answers {
		ptr, ok := rr.Body.(*dnsmessage.PTRResource)
		if !ok || !strings.EqualFold(rr.Header.Name.String(), q.String()) || rr.Header.TTL == 0 || rr.Header.Class&0x7fff != dnsmessage.ClassINET {
			continue
		}
		host := strings.TrimSuffix(ptr.PTR.String(), ".")
		if !strings.HasSuffix(strings.ToLower(host), ".local") {
			continue
		}
		name := host[:len(host)-6]
		if name == "" || !validDisplayName(name) || found != "" && found != name {
			return ""
		}
		found = name
	}
	return found
}
