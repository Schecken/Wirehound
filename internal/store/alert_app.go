package store

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
)

// Correlation is display-only. Never use an estimate to mute a peer.
type appClue struct{ peer, domain, service string }
type appMinute struct {
	scope, client string
	stamp         int64
}
type appLookup struct {
	decoder detailDecoder
	minutes map[appMinute][]appClue
	raw     int
}

func alertService(domain, service string) string {
	if domain == "" {
		return ""
	}
	under := func(root string) bool { return domain == root || strings.HasSuffix(domain, "."+root) }
	switch {
	case under("moomoo.com"):
		return "moomoo"
	case domain == "cdnquote.futunn.com":
		return "Futu market data"
	case under("finance.yahoo.com"):
		return "Yahoo Finance"
	}
	if r, _ := (&passive.Applications{}).Resolve(domain); r.Service != "" {
		return r.Service
	}
	if identified(service) && len(service) <= 60 && service != domain {
		return service
	}
	return ""
}

// Reuse one saved minute per scoped client. Never infer proximity from
// folded quarter-hour or hourly data. For fresh/unpacked minutes, limit
// the entire request to two small indexed reads, even on a busy gateway.
func (l *appLookup) clues(ctx context.Context, tx *sql.Tx, dataset string, k appMinute) []appClue {
	if l.minutes == nil {
		l.minutes = make(map[appMinute][]appClue)
	}
	if v, found := l.minutes[k]; found {
		return v
	}
	if len(l.minutes) >= 25 {
		return nil
	}
	var clues []appClue
	add := func(peer, name, service string) {
		if n := watchDomain(name); n != "" {
			clues = append(clues, appClue{peer, n, service})
		}
	}
	var body []byte
	err := tx.QueryRowContext(ctx, "SELECT body FROM breakdown WHERE dataset=? AND stamp=?", dataset, k.stamp).Scan(&body)
	if err == nil {
		d := &l.decoder
		if raw, ok := d.read(body); ok && d.decode(raw, k.scope, k.client) {
			for _, row := range d.rows {
				f := row.fields
				add(string(f[4]), string(f[2]), string(f[3]))
			}
		}
	} else if err == sql.ErrNoRows && l.raw < 2 {
		l.raw++
		rows, e := tx.QueryContext(ctx, `SELECT peer,domain,service FROM (
    SELECT scope,local_addr,peer,domain,service,direction FROM contribution
    WHERE dataset=? AND end_ns>=? AND end_ns<? ORDER BY end_ns DESC LIMIT 512
   ) WHERE scope=? AND local_addr=? AND direction IN ('upload','download')`, dataset, k.stamp*1e9, (k.stamp+60)*1e9, k.scope, k.client)
		if e == nil {
			defer rows.Close()
			for rows.Next() {
				var peer, name, service string
				if rows.Scan(&peer, &name, &service) != nil {
					return nil
				}
				add(peer, name, service)
			}
			if rows.Err() != nil {
				return nil
			}
		}
	}
	l.minutes[k] = clues
	return clues
}

func (l *appLookup) estimate(ctx context.Context, tx *sql.Tx, dataset string, e model.CountryEvent) *model.AppEstimate {
	t, err := time.Parse(time.RFC3339Nano, e.Last)
	client := e.Src
	if e.Peer == client {
		client = e.Dst
	} else if e.Peer != e.Dst {
		return nil
	}
	if err != nil || client == "" || e.Scope == "" || e.Peer == "" {
		return nil
	}
	// Direct service domains need no extra database work.
	if e.Domain != "" && e.Domain != "cdnquote.futunn.com" && alertService(e.Domain, "") != "" {
		return inferApp(e.Peer, e.Domain, nil)
	}
	k := appMinute{e.Scope, client, t.Unix() / 60 * 60}
	return inferApp(e.Peer, e.Domain, l.clues(ctx, tx, dataset, k))
}

func inferApp(peer, domain string, clues []appClue) *model.AppEstimate {
	result := func(name, confidence, reason string) *model.AppEstimate {
		return &model.AppEstimate{Name: name, Confidence: confidence, Reason: reason}
	}
	// Count distinct names, never packets, so one noisy background call
	// cannot outvote a conflicting destination.
	apps := map[string]map[string]bool{}
	peers := map[string]string{}
	for _, c := range clues {
		app := alertService(c.domain, c.service)
		if c.peer == peer {
			if prior, seen := peers[c.domain]; seen && prior != app {
				app = ""
			}
			peers[c.domain] = app
		}
		if app == "" {
			continue
		}
		if apps[app] == nil {
			apps[app] = map[string]bool{}
		}
		apps[app][c.domain] = true
	}
	direct := alertService(domain, "")
	if direct == "" && domain != "" {
		direct = peers[domain]
	}
	// Futu quote infrastructure alone does not identify a moomoo client.
	quote := "cdnquote.futunn.com"
	if (domain == quote || domain == "" && len(peers) == 1 && peers[quote] != "") && len(apps["moomoo"]) >= 2 {
		return result("moomoo", "Medium", "Futu quotes at this IP. This device also contacted "+examples(apps["moomoo"])+" in the same minute.")
	}
	if direct != "" {
		return result(direct, "High", "The alert hostname "+domain+" matches this service.")
	}
	if domain != "" {
		return nil
	}
	if len(peers) > 0 {
		var match, example string
		for host, app := range peers {
			if app == "" || match != "" && match != app {
				return nil
			}
			match = app
			if example == "" || host < example {
				example = host
			}
		}
		return result(match, "Medium", "This device used "+example+" at this IP in the same minute. The IP may be shared.")
	}
	// Related quote infrastructure can corroborate the app, but
	// timing by itself is only weak evidence for an unrelated address.
	if len(apps["moomoo"]) >= 2 {
		delete(apps, "Futu market data")
	}
	if len(apps) == 1 {
		for app, hosts := range apps {
			if len(hosts) >= 2 {
				return result(app, "Low", "This device used "+examples(hosts)+" in the same minute. Timing only, no IP match.")
			}
		}
	}
	return nil
}

func examples(hosts map[string]bool) string {
	names := slices.Sorted(maps.Keys(hosts))
	return names[0] + " and " + names[1]
}
