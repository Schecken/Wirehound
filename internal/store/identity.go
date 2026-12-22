package store

import (
	"math/big"
	"sort"
	"strconv"
	"strings"
	"wirehound/internal/model"
)

// Only named applications count toward coverage. A transport, host, AS or
// inferred traffic pattern cannot claim bytes for a particular application.
func identified(service string) bool {
	switch service {
	case "", "Unknown", "HTTP", "HTTPS", "QUIC", "TCP", "UDP", "DNS", "TLS",
		"SSH", "NTP", "DHCP", "MDNS", "ICMP", "ICMPV6", "STUN", "RTP", "RTCP", "SMTP", "IMAP", "POP3", "FTP", "HTTP2", "HTTP3", "DoH_DoT", "DTLS", "IPsec":
		return false
	}
	return !strings.HasSuffix(service, "?") && !strings.HasPrefix(service, "TCP ") && !strings.HasPrefix(service, "UDP ")
}
func appEvidence(note, service, domain string) string {
	note = " " + note
	if strings.Contains(note, " App override") {
		return "Manual"
	}
	if strings.Contains(note, " nDPI") {
		return "nDPI"
	}
	if strings.Contains(note, " EVE ") {
		return "Suricata EVE"
	}
	if strings.Contains(note, " TLS SNI") || strings.Contains(note, " QUIC SNI") || strings.Contains(note, " HTTP Host") {
		return "Direct"
	}
	if strings.Contains(note, " Pi-hole · DNS association") {
		return "Pi-hole DNS"
	}
	if strings.Contains(note, " DNS answer") || strings.Contains(note, " DNS association") {
		return "DNS"
	}
	if domain != "" && domain != "Unknown" || identified(service) {
		return "Recorded"
	}
	return "Unknown"
}

// Keep the original Evidence field for clients that group direct observations.
func identification(note, service, domain string) (method, confidence string) {
	method = appEvidence(note, service, domain)
	switch method {
	case "Direct":
		for _, name := range []string{"QUIC SNI", "TLS SNI", "HTTP Host"} {
			if strings.Contains(note, name) {
				return name, "Observed"
			}
		}
	case "Manual":
		return method, "Assigned"
	case "DNS", "Pi-hole DNS":
		return method, "Probable"
	case "nDPI":
		return method, "Classified"
	case "Suricata EVE":
		return method, "Reported"
	case "Recorded":
		return method, "Unverified"
	}
	return method, "Unknown"
}

type gaps struct {
	totals  map[string]*big.Int
	partial bool
}

func (g *gaps) add(domain, peer string, n *big.Int) {
	if g.totals == nil {
		g.totals = make(map[string]*big.Int)
	}
	k := domain
	if k == "" || k == "Unknown" {
		k = peer
	}
	if g.totals[k] == nil {
		if len(g.totals) >= 2048 {
			g.partial = true
			return
		}
		g.totals[k] = new(big.Int)
	}
	g.totals[k].Add(g.totals[k], n)
}
func (g gaps) finish(u *model.LocalUsage) {
	u.Partial = g.partial
	names := make([]string, 0, len(g.totals))
	for k := range g.totals {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		c := g.totals[names[i]].Cmp(g.totals[names[j]])
		if c == 0 {
			return names[i] < names[j]
		}
		return c > 0
	})
	for _, name := range names[:min(len(names), 10)] {
		u.Gaps = append(u.Gaps, model.Gap{Destination: name, Bytes: g.totals[name].String()})
	}
}
func activity(f model.LocalFlow) string {
	if f.Summary || f.Direction == "internal" || f.Port == nil || identified(f.Service) {
		return ""
	}
	p, e := strconv.ParseUint(f.Packets, 10, 64)
	b, err := strconv.ParseUint(f.Bytes, 10, 64)
	if e != nil || err != nil || p < 20 {
		return ""
	}
	port := *f.Port
	if f.Protocol == "UDP" {
		switch {
		case port >= 3478 && port <= 3481 || port == 19302 || port == 5349:
			return "Possible call or relay · UDP port and packet count"
		case (port >= 27000 && port <= 27100 || port == 3074) && b/p < 600:
			return "Possible gaming · small UDP packets and port"
		}
	}
	if f.Direction == "upload" && p >= 100 && b/p >= 1050 {
		return "Bulk upload · large outbound packets"
	}
	if f.Protocol == "UDP" && p >= 150 && b/p < 250 {
		return "Interactive or control · frequent small UDP packets"
	}
	if (port == 443 || port == 80) && f.Direction == "download" && b/p < 600 && p < 100 {
		return "Short web exchange · small inbound packets"
	}
	if (port == 443 || port == 80) && f.Direction == "download" && p >= 100 && b/p >= 1100 {
		return "Bulk download or streaming · large inbound packets"
	}
	return ""
}
