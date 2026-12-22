package store

import (
	"math/big"
	"net/netip"
	"wirehound/internal/intel"
	"wirehound/internal/model"
)

// One bounded pass supplies Internet rankings, pairs and chart series.
// Older breakdowns retain addresses and services, but no packet counts.
type intervalRanks struct {
	rows      [7]map[string]*group
	other     [7]group
	countries map[string]string
	unknown   big.Int
}

func newIntervalRanks() *intervalRanks {
	a := &intervalRanks{countries: make(map[string]string)}
	for i := range a.rows {
		a.rows[i] = make(map[string]*group)
	}
	return a
}
func (a *intervalRanks) country(peer string) string {
	if c, ok := a.countries[peer]; ok {
		return c
	}
	ip, _ := netip.ParseAddr(peer)
	c := intel.PeerCountry(ip)
	if c == "" {
		c = "Unlocated"
	}
	if len(a.countries) < 2048 {
		a.countries[peer] = c
	}
	return c
}
func (s *inspectorScan) intervalEntry(scope, addr, peer, dir, domain, service, protocol, category, country string, n *big.Int) {
	id := [3]string{scope, addr, peer}
	p := s.pairs[id]
	if p == nil && len(s.pairs) < 2048 {
		p = &pairCount{flow: model.LocalFlow{Scope: scope, From: addr, To: peer, Country: country}}
		s.pairs[id] = p
	}
	if p != nil {
		p.total.Add(&p.total, n)
		if identified(domain) {
			if p.flow.Domain == "" {
				p.flow.Domain = domain
			} else if p.flow.Domain != domain {
				p.flow.Domain = "Multiple domains"
			}
		}
		if identified(service) {
			if p.flow.Service == "" {
				p.flow.Service = service
			} else if p.flow.Service != service {
				p.flow.Service = "Multiple services"
			}
		}
	} else {
		s.result.Limited = true
	}
	if s.ranks == nil || dir == "internal" {
		return
	}
	if domain == "Unknown" || domain == "" {
		s.ranks.unknown.Add(&s.ranks.unknown, n)
	}
	for i, name := range []string{scope + " · " + addr, peer, protocol, domain, country, service, category} {
		if name == "" {
			name = "Unknown"
		}
		m := s.ranks.rows[i]
		g := m[name]
		if g == nil {
			if len(m) < 1024 {
				g = &group{name: name}
				m[name] = g
			} else {
				g = &s.ranks.other[i]
				s.result.Limited = true
			}
		}
		g.add(dir, n)
	}
}
func (a *intervalRanks) report(r *model.InspectorHistory, dataset string) *model.Summary {
	s := &model.Summary{Devices: len(a.rows[0]), Settled: r.Profile.Records}
	s.Dataset = dataset
	s.Coverage = "Internet summaries"
	s.Download, s.Upload, s.Total = r.Usage.Download, r.Usage.Upload, r.Usage.Total
	s.Unknown = a.unknown.String()
	s.Unlocated = "0"
	s.MapTotals = mapTotals(a.rows[4])
	for i, title := range []string{"Devices", "Remote peers", "Protocols", "Domains", "Locations", "Services", "Categories"} {
		var b leaderboard
		b.other = a.other[i]
		for _, g := range a.rows[i] {
			b.finish(g)
		}
		s.Rankings = append(s.Rankings, b.rows(title))
	}
	if g := a.rows[4]["Unlocated"]; g != nil {
		s.Unlocated = g.total.String()
	}
	return s
}
