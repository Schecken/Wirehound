package store

import (
	"math/big"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

// Short and filtered reports already fold by domain. Keep only matching
// groups, counting unlisted names without keeping a second copy. For very
// large sets the ranking streams in name order, so the limit is stable.
type overviewNames struct {
	list                                policy.AdList
	matches                             []*siteCount
	checked, named, tunnel, tunnelNamed big.Int
}

func (p *overviewNames) visit(g *group) {
	name := watchDomain(g.name)
	if name == "" {
		return
	}
	p.named.Add(&p.named, &g.total)
	if _, ok := p.list.Lookup(name); ok {
		if len(p.matches) >= 512 {
			// An unreported match must not count as checked.
			return
		}
		site := &siteCount{domain: name}
		site.add("upload", &g.up)
		site.add("download", &g.down)
		p.matches = append(p.matches, site)
	}
	p.checked.Add(&p.checked, &g.total)
}

func (p *overviewNames) result() model.AdCheck {
	contacts, _ := contactsFor(p.matches, p.list)
	var allNamed big.Int
	allNamed.Add(&p.named, &p.tunnelNamed)
	return model.AdCheck{
		AdContacts: contacts, AdCheckedBytes: p.checked.String(),
		HostnameBytes: allNamed.String(), WireGuardBytes: p.tunnel.String(),
		WireGuardNamed: p.tunnelNamed.String(),
	}
}
