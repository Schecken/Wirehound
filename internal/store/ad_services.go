package store

import (
	"sort"
	"strings"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

// Reuse the scoped site scan before the top-ten cutoff. At most 512
// domain/service pairs reach this step, independent of the time range.
func adContacts(sites []*siteCount) *model.AdContacts {
	return contactsFor(sites, nil)
}
func contactsFor(sites []*siteCount, extra policy.AdList) *model.AdContacts {
	matches := map[string]*group{}
	var total group
	for _, site := range sites {
		if _, ok := extra.Lookup(site.domain); !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(site.domain, "."))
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
		return nil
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
	for _, g := range ranked[:min(len(ranked), 8)] {
		service, _ := extra.Lookup(g.name)
		out.Top = append(out.Top, model.AdContact{Domain: g.name, Category: service.Category, Provider: service.Provider, Total: g.total.String()})
	}
	return out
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
			keep = append(keep, report)
		}
	}
	c.entries = keep
}

// AdSample uses only already-ranked domains when no detailed scan is available.
func (st *Store) AdSample(rows []model.Rank) *model.AdContacts {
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
