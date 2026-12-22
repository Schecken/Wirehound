package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"sort"

	"wirehound/internal/model"
)

type siteCount struct {
	domain, service, evidence string
	group
}
type siteTotals struct {
	all, rest                      group
	named, unmatched, hint, absent big.Int
	top                            []*siteCount
	unknown                        *siteCount
}

func (s *siteTotals) finish(v *siteCount, limit int) {
	if v == nil {
		return
	}
	if identified(v.service) {
		s.named.Add(&s.named, &v.total)
	} else if v.domain != "" && v.domain != "Unknown" {
		s.unmatched.Add(&s.unmatched, &v.total)
	} else if v.service != "" && v.service != "Unknown" {
		s.hint.Add(&s.hint, &v.total)
	} else {
		s.absent.Add(&s.absent, &v.total)
	}
	s.all.add("upload", &v.up)
	s.all.add("download", &v.down)
	// Input is already in deterministic domain/service order for ties.
	pos := sort.Search(len(s.top), func(i int) bool { return s.top[i].total.Cmp(&v.total) < 0 })
	s.top = append(s.top, nil)
	copy(s.top[pos+1:], s.top[pos:])
	s.top[pos] = v
	if len(s.top) > limit {
		old := s.top[limit]
		if old.domain == "Unknown" && old.service == "Unknown" {
			s.unknown = old
		} else {
			s.rest.add("upload", &old.up)
			s.rest.add("download", &old.down)
		}
		s.top = s.top[:limit]
	}
}
func (s *siteTotals) result() *model.LocalUsage {
	r := &model.LocalUsage{Identified: s.named.String(), Upload: s.all.up.String(), Download: s.all.down.String(), Total: s.all.total.String(), Sites: []model.LocalSite{}}
	r.UnmatchedDomain = s.unmatched.String()
	r.ProtocolOnly = s.hint.String()
	r.NoLabel = s.absent.String()
	groups := s.top
	if s.unknown != nil {
		groups = append(groups, s.unknown)
	}
	for _, v := range groups {
		r.Sites = append(r.Sites, model.LocalSite{Evidence: v.evidence, Domain: v.domain, Service: v.service, Upload: v.up.String(), Download: v.down.String(), Total: v.total.String()})
	}
	if s.rest.total.Sign() > 0 {
		r.Sites = append(r.Sites, model.LocalSite{Other: true, Upload: s.rest.up.String(), Download: s.rest.down.String(), Total: s.rest.total.String()})
	}
	return r
}

// Stream ordered groups from the same snapshot as the board. Each transfer
// contributes once even when both a service and a DNS label are available.
func localUsage(ctx context.Context, tx *sql.Tx, table, where string, args []any, out *model.LocalSnapshot, devices bool) error {
	fields, order, limit := "'',''", "domain,service", 40
	type endpoint struct{ scope, address string }
	visible := map[endpoint]*model.LocalHost{}
	if devices {
		fields, order, limit = "scope,local_addr", "scope,local_addr,domain,service", 4
		for i := range out.Hosts {
			h := &out.Hosts[i]
			visible[endpoint{h.Scope, h.Address}] = h
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+fields+",domain,service,direction,bytes_decimal,peer,coalesce(fingerprint,'') FROM "+table+where+" AND direction IN ('upload','download') ORDER BY "+order, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var missing gaps
	var last endpoint
	var totals siteTotals
	var current *siteCount
	finish := func() {
		totals.finish(current, limit)
		if devices {
			if h := visible[last]; h != nil {
				h.Usage = totals.result()
			}
		} else {
			out.Usage = totals.result()
			missing.finish(out.Usage)
		}
		totals = siteTotals{}
		current = nil
	}
	var id endpoint
	var domain, service, dir, raw, peer, note string
	var n big.Int
	for rows.Next() {
		if err = rows.Scan(&id.scope, &id.address, &domain, &service, &dir, &raw, &peer, &note); err != nil {
			return err
		}
		if devices && visible[id] == nil {
			continue
		}
		if id != last {
			finish()
			last = id
		}
		if current == nil || current.domain != domain || current.service != service {
			totals.finish(current, limit)
			current = &siteCount{domain: domain, service: service}
		}
		if _, ok := n.SetString(raw, 10); !ok || n.Sign() < 0 {
			return errors.New("invalid stored byte count")
		}
		if !devices && !identified(service) {
			missing.add(domain, peer, &n)
		}
		source := appEvidence(note, service, domain)
		if current.evidence == "" {
			current.evidence = source
		} else if current.evidence != source {
			current.evidence = "Mixed"
		}
		current.add(dir, &n)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	finish()
	return nil
}
