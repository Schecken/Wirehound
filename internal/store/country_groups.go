package store

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

// A separate on-demand read keeps this work off the inbox refresh path. Select
// by the time index before looking up per-record labels. Optional daily
// comparisons run after grouping and cannot affect record membership.
const countrySample = 1024
const countryGroupQuery = `SELECT a.id,a.at,coalesce(a.first_ns,a.at),a.hits,
 coalesce(a.scope,''),a.src,a.dst,a.transport,a.service_port,
 coalesce(d.peer,''),coalesce(d.domain,''),` + alertState + `
 FROM signature a INDEXED BY signature_time
 LEFT JOIN country_detail d ON d.dataset=a.dataset AND d.id=a.id
 LEFT JOIN alert_review r ON r.dataset=a.dataset AND r.id=a.id` + quietJoin + `
 WHERE a.dataset=? AND a.title=? AND a.id GLOB 'packet/country/*'
 ORDER BY a.at DESC,a.id DESC LIMIT ?`

type countryRoute struct {
	scope, client, peer, domain, protocol string
	port                                  int
}

type countrySeries struct {
	group                          model.CountryGroup
	earliest, earliestHits, latest int64
	reviewedWindow                 int64
	reviewedSent, reviewedReceived bool
}

// Records arrive newest first. Count both directions in one UTC window once.
// The whole earliest window is the baseline, including any replies.
func (s *countrySeries) add(record model.CountryMatch, second int64) {
	g := &s.group
	if g.Windows == 0 {
		s.latest = second
	}
	window := second / 300
	if g.Windows == 0 || s.earliest != window {
		g.Windows++
		s.earliest = window
		s.earliestHits = 0
	}
	s.earliestHits += record.Hits
	if record.Received {
		g.ReceivedHits += record.Hits
	} else {
		g.SentHits += record.Hits
	}
	g.RepeatHits = g.SentHits + g.ReceivedHits - s.earliestHits
	g.Records = append(g.Records, record)
}

func (st *Store) CountryGroups(ctx context.Context, dataset, code, view string) (model.CountryGroups, error) {
	var result model.CountryGroups
	if !model.ValidID(dataset) || !watchCode.MatchString(code) || view != "open" && view != "history" {
		return result, errors.New("invalid country watch")
	}
	var ads policy.AdList
	if current := st.monitor.ads.Load(); current != nil {
		ads = *current
	}
	rows, err := st.reader.QueryContext(ctx, countryGroupQuery, dataset, "Country watch · "+code, countrySample+1)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	series := make(map[countryRoute]*countrySeries)
	clients, peers := make(map[[2]string]bool), make(map[string]bool)
	var ordered []*countrySeries
	var oldest int64
	for scanned := 0; rows.Next(); scanned++ {
		if scanned == countrySample {
			result.Limited = true
			break
		}
		var key countryRoute
		var item model.CountryMatch
		var at, first int64
		var src, dst string
		var port *uint16
		if err := rows.Scan(&item.ID, &at, &first, &item.Hits, &key.scope, &src, &dst,
			&key.protocol, &port, &key.peer, &key.domain, &item.State); err != nil {
			return result, err
		}
		include := (view == "open") == (item.State == "open")
		if include {
			// Keep all counts exact when consumed by a browser.
			if item.Hits < 1 || item.Hits > (1<<53-1)-result.Hits {
				return result, errors.New("invalid country match count")
			}
			item.First = time.Unix(0, first).UTC().Format(time.RFC3339Nano)
			item.Last = time.Unix(0, at).UTC().Format(time.RFC3339Nano)
			if result.Records == 0 {
				result.Last, oldest = item.Last, first
			}
			oldest = min(oldest, first)
			result.Records++
			result.Hits += item.Hits
		} else if view == "history" {
			continue
		}
		item.Received = src == key.peer
		key.client = src
		if item.Received {
			key.client = dst
		}
		// Older records may lack a known remote endpoint. Do not infer
		// one from private address ranges or bucket unrelated unknowns.
		_, peerErr := netip.ParseAddr(key.peer)
		_, clientErr := netip.ParseAddr(key.client)
		domain := watchDomain(key.domain)
		if key.scope == "" || key.protocol == "" || peerErr != nil || clientErr != nil ||
			src == dst || (src != key.peer && dst != key.peer) ||
			(key.domain != "" && domain == "") {
			if include {
				result.UnresolvedHits += item.Hits
			}
			continue
		}
		key.domain = domain
		key.port = -1
		if port != nil {
			key.port = int(*port)
		}
		s := series[key]
		second := time.Unix(0, at).Unix()
		if !include {
			// An earlier reviewed record is context only. Its hits do not
			// inflate the open total or make this a repeat in the inbox.
			if s != nil && second/300 < s.latest/300 {
				if !s.group.PreviouslyReviewed {
					s.reviewedWindow = second / 300
				}
				if s.reviewedWindow == second/300 {
					s.reviewedSent = s.reviewedSent || !item.Received
					s.reviewedReceived = s.reviewedReceived || item.Received
				}
				s.group.PreviouslyReviewed = true
			}
			continue
		}
		clients[[2]string{key.scope, key.client}], peers[key.peer] = true, true
		if s == nil {
			g := model.CountryGroup{Scope: key.scope, Client: key.client, Peer: key.peer, Domain: key.domain, Protocol: key.protocol, Port: port}
			if key.domain != "" {
				g.Service = alertService(key.domain, "")
				if label, ok := ads.Lookup(key.domain); ok {
					g.Provider, g.Category = label.Provider, label.Category
				}
			}
			s = &countrySeries{group: g}
			series[key] = s
			ordered = append(ordered, s)
		}
		s.add(item, second)
	}
	if err = rows.Err(); err != nil {
		return result, err
	}
	// The 1,025th row can leave the cursor open on a single-reader store.
	if err = rows.Close(); err != nil {
		return result, err
	}
	days := st.countryBaselines(ctx, dataset, code, clients, ordered)
	if result.Records != 0 {
		result.First = time.Unix(0, oldest).UTC().Format(time.RFC3339Nano)
	}
	result.Clients, result.Peers = len(clients), len(peers)
	// Use the newest record as the stable tiebreaker.
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := &ordered[i].group, &ordered[j].group
		return a.SentHits+a.ReceivedHits > b.SentHits+b.ReceivedHits
	})
	result.Groups = make([]model.CountryGroup, 0, len(ordered))
	for _, s := range ordered {
		if view == "open" {
			s.group.Pattern = s.pattern(dataset, code, days, result.Limited)
		}
		result.RepeatHits += s.group.RepeatHits
		result.Groups = append(result.Groups, s.group)
	}
	return result, nil
}
