package store

import (
	"context"
	"database/sql"
	"net/netip"
	"sort"
	"time"

	"wirehound/internal/appdb"
	"wirehound/internal/model"
)

// Read existing compressed history once per page. Associations are hints,
// never an attribution or an automatic exception. Keep known shared names.
func countryContext(ctx context.Context, tx *sql.Tx, dataset, code string, p *model.CountryPage) {
	if len(p.Events) == 0 {
		return
	}
	muted := map[string]bool{}
	for _, m := range p.Mutes {
		if m.Code == code {
			muted[m.Target] = true
		}
	}
	type associations struct {
		names map[string]bool
		until int64
	}
	peers := map[string]*associations{}
	for i := range p.Events {
		e := &p.Events[i]
		addr, err := netip.ParseAddr(e.Peer)
		if err != nil {
			continue
		}
		e.Operator = appdb.Provider(addr)
		if peers[e.Peer] == nil {
			t, _ := time.Parse(time.RFC3339Nano, e.Last)
			peers[e.Peer] = &associations{map[string]bool{}, t.Unix()}
		}
		if e.Domain != "" {
			peers[e.Peer].names[e.Domain] = true
		}
	}
	if len(peers) == 0 {
		return
	}
	end, _ := time.Parse(time.RFC3339Nano, p.Events[0].Last)
	// Limit optional decoding even on high-volume gateways.
	rows, err := tx.QueryContext(ctx, detailWindow+" LIMIT 1440", dataset, end.Unix()-86400, end.Unix()+1)
	if err == nil {
		defer rows.Close()
		var d detailDecoder
		remaining := 12 << 20
		for rows.Next() {
			var stamp, span int64
			var body []byte
			if rows.Scan(&stamp, &span, &body) != nil {
				break
			}
			raw, ok := d.read(body)
			remaining -= len(raw)
			if remaining < 0 {
				break
			}
			if !ok || !d.decode(raw, "", "") {
				continue
			}
			for _, row := range d.rows {
				f := row.fields
				a := peers[string(f[4])]
				if a == nil || stamp+span > a.until {
					continue
				}
				name := watchDomain(string(f[2]))
				if name != "" && (len(a.names) < 8 || muted[name]) {
					a.names[name] = true
				}
			}
		}
	}
	for i := range p.Events {
		e := &p.Events[i]
		if a := peers[e.Peer]; a != nil {
			for n := range a.names {
				if n != e.Domain {
					e.Related = append(e.Related, n)
				}
			}
			sort.Slice(e.Related, func(i, j int) bool {
				x, y := e.Related[i], e.Related[j]
				if muted[x] != muted[y] {
					return muted[x]
				}
				return x < y
			})
			e.Related = e.Related[:min(5, len(e.Related))]
		}
	}
}
