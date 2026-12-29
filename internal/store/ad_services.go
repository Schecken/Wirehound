package store

import (
	"maps"
	"math/big"
	"slices"
	"sort"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

// The first 512 domain/service pairs support the site ranking. Beyond
// those, retain only hostnames and direction for ad checks. Reserve half
// the additional slots for matches on busy networks.
const extraAdHosts = 512

type inspectorNames struct {
	list                 policy.AdList
	extra                map[string]*siteCount
	repeated             map[string]*siteCount
	unretained, unlisted big.Int
	tunnel, tunnelNamed  big.Int
}

func (p *inspectorNames) add(domain, service, dir string, n *big.Int, overflow bool, ranked map[[2]string]*siteCount) {
	if !overflow && service != "WireGuard" {
		return
	}
	name := watchDomain(domain)
	if service == "WireGuard" {
		p.tunnel.Add(&p.tunnel, n)
		if name != "" {
			p.tunnelNamed.Add(&p.tunnelNamed, n)
		}
		// Keep endpoint names in the traffic ledger, never in provider
		// matches or the hostname budget reserved for actual sites.
		return
	}
	if !overflow || name == "" {
		return
	}
	site := p.extra[name]
	if site == nil {
		if len(p.extra) >= extraAdHosts/2 {
			_, listed := p.list.Lookup(name)
			if !listed || len(p.extra) >= extraAdHosts {
				// A previously ranked hostname can acquire another service
				// label. Keep its additional bytes for privacy only. Build
				// this bounded index once, after the ranking has filled.
				if p.repeated == nil {
					p.repeated = make(map[string]*siteCount, len(ranked))
					for key := range ranked {
						if host := watchDomain(key[0]); host != "" {
							p.repeated[host] = nil
						}
					}
				}
				if seen, ok := p.repeated[name]; ok {
					if seen == nil {
						seen = &siteCount{domain: name}
						p.repeated[name] = seen
					}
					seen.add(dir, n)
					return
				}
				// Every valid name contributes to visibility. A listed
				// match without room for its bytes cannot count as checked.
				p.unretained.Add(&p.unretained, n)
				if !listed {
					p.unlisted.Add(&p.unlisted, n)
				}
				return
			}
		}
		if p.extra == nil {
			p.extra = make(map[string]*siteCount)
		}
		site = &siteCount{domain: name}
		p.extra[name] = site
	}
	site.add(dir, n)
}

func (p *inspectorNames) result(sites []*siteCount, list policy.AdList) model.AdCheck {
	for _, site := range p.extra {
		sites = append(sites, site)
	}
	for _, site := range p.repeated {
		if site != nil {
			sites = append(sites, site)
		}
	}
	contacts, retained := collectContacts(sites, list)
	var checked, named big.Int
	named.Add(retained, &p.unretained)
	named.Add(&named, &p.tunnelNamed)
	return model.AdCheck{
		AdContacts:     contacts,
		AdCheckedBytes: checked.Add(retained, &p.unlisted).String(),
		HostnameBytes:  named.String(),
		WireGuardBytes: p.tunnel.String(),
		WireGuardNamed: p.tunnelNamed.String(),
	}
}

// Reuse the scoped site scan before the top-ten cutoff.
func adContacts(sites []*siteCount) *model.AdContacts {
	matches, _ := contactsFor(sites, nil)
	return matches
}

func contactsFor(sites []*siteCount, extra policy.AdList) (*model.AdContacts, string) {
	contacts, checked := collectContacts(sites, extra)
	return contacts, checked.String()
}

// Only bytes with a usable hostname in the retained sample can be checked.
// Combine all service labels before ranking a hostname or its provider.
func collectContacts(sites []*siteCount, extra policy.AdList) (*model.AdContacts, *big.Int) {
	matches := map[string]*group{}
	var total group
	var checked big.Int
	for _, site := range sites {
		if site.service == "WireGuard" {
			continue
		}
		name := watchDomain(site.domain)
		if name == "" {
			continue
		}
		checked.Add(&checked, &site.up)
		checked.Add(&checked, &site.down)
		if _, ok := extra.Lookup(name); !ok {
			continue
		}
		g := matches[name]
		if g == nil {
			g = &group{name: name}
			matches[name] = g
		}
		g.add("upload", &site.up)
		g.add("download", &site.down)
		total.add("upload", &site.up)
		total.add("download", &site.down)
	}
	if len(matches) == 0 {
		return nil, &checked
	}
	ranked := make([]*group, 0, len(matches))
	for _, g := range matches {
		ranked = append(ranked, g)
	}
	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		cmp := a.total.Cmp(&b.total)
		return cmp > 0 || cmp == 0 && a.name < b.name
	})
	out := &model.AdContacts{Domains: len(matches), Total: total.total.String(), Upload: total.up.String(), Download: total.down.String()}
	// Rank providers independently. Many small domains can together account
	// for more traffic than any one of the top eight domains.
	type provider struct {
		group
		domains           int
		categories, names []string
		destinations      []model.AdContact
	}
	providers := map[string]*provider{}
	var ordered []*provider
	for _, g := range ranked {
		service, _ := extra.Lookup(g.name)
		p := providers[service.Provider]
		if p == nil {
			p = &provider{group: group{name: service.Provider}}
			providers[p.name] = p
			ordered = append(ordered, p)
		}
		p.add("upload", &g.up)
		p.add("download", &g.down)
		p.domains++
		if len(out.Top) < 8 || len(p.names) < 3 {
			contact := model.AdContact{Domain: g.name, Category: service.Category, Provider: service.Provider, Purpose: service.Purpose(g.name),
				Upload: g.up.String(), Download: g.down.String(), Total: g.total.String()}
			if len(out.Top) < 8 {
				out.Top = append(out.Top, contact)
			}
			if len(p.names) < 3 {
				p.names = append(p.names, g.name)
				p.destinations = append(p.destinations, contact)
			}
		}
		if !slices.Contains(p.categories, service.Category) {
			p.categories = append(p.categories, service.Category)
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		cmp := a.total.Cmp(&b.total)
		return cmp > 0 || cmp == 0 && a.name < b.name
	})
	out.ProviderCount = len(ordered)
	for _, p := range ordered[:min(len(ordered), 8)] {
		slices.Sort(p.categories)
		out.Providers = append(out.Providers, model.AdProvider{Provider: p.name, Domains: p.domains, Categories: p.categories, TopDomains: p.names,
			Destinations: p.destinations,
			Upload:       p.up.String(), Download: p.down.String(), Total: p.total.String()})
	}
	return out, &checked
}

// ReplaceAdList receives a validated immutable snapshot. Invalidate completed
// reports but leave in-flight scans intact until they are ready to classify.
func (st *Store) ReplaceAdList(list policy.AdList) {
	c := &st.history
	c.Lock()
	defer c.Unlock()
	c.ads = list
	st.monitor.ads.Store(&list)
	keep := c.entries[:0]
	for _, report := range c.entries {
		if report.result.Pending {
			// Retained hosts are rechecked at finish. Aggregate-only
			// misses cannot be tested against changed rules.
			if !maps.Equal(report.names.list, list) {
				report.names.unlisted.SetUint64(0)
			}
			report.names.list = list
			keep = append(keep, report)
		}
	}
	c.entries = keep
}

// AdSample uses only already-ranked domains when no detailed scan is available.
func (st *Store) AdSample(rows []model.Rank) (*model.AdContacts, string) {
	st.history.Lock()
	ads := st.history.ads
	st.history.Unlock()
	var sites []*siteCount
	for _, row := range rows {
		site := &siteCount{domain: row.Name}
		if _, ok := site.up.SetString(row.Upload, 10); !ok {
			continue
		}
		if _, ok := site.down.SetString(row.Download, 10); !ok {
			continue
		}
		sites = append(sites, site)
	}
	return contactsFor(sites, ads)
}
