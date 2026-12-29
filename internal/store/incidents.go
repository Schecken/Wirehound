package store

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

// A separate read-only projection. Never mutate historical ad totals or
// count inferred providers, WireGuard transport, or raw flow data again.
type incidentCache struct {
	entries [2]incidentEntry

	sync.Mutex
}

type incidentEntry struct {
	dataset string
	expires time.Time
	report  model.PrivacyIncidents
}
type incidentKey struct {
	scope, ip, category, provider string
	day                           int64
}
type incidentBuilder struct {
	model.PrivacyIncidents
	index map[incidentKey]*model.ServiceDay
}

func (b *incidentBuilder) add(r detailRow, t, span int64) {
	if string(r.fields[3]) == "WireGuard" || r.up == 0 && r.down == 0 {
		return
	}
	host := string(r.fields[2])
	category, provider := policy.PrivacySignal(host)
	if category == "" {
		return
	}
	host = watchDomain(host)
	ip := string(r.fields[1])
	if _, err := netip.ParseAddr(ip); err != nil || host == "" || len(r.fields[0]) > 128 {
		b.Limited = true
		return
	}
	const maxSafe = 1<<53 - 1
	if r.up > maxSafe || r.down > maxSafe {
		b.Limited = true
		return
	}
	k := incidentKey{string(r.fields[0]), ip, category, provider, t - t%86400}
	v := b.index[k]
	if v == nil {
		if len(b.Services) >= 512 {
			b.Limited = true
			return
		}
		v = &model.ServiceDay{Scope: k.scope, IP: ip, Category: category, Provider: provider, Day: k.day, First: t, End: t + span}
		b.Services = append(b.Services, v)
		b.index[k] = v
	}
	if r.up > maxSafe-v.Sent || r.down > maxSafe-v.Received {
		b.Limited = true
		return
	}
	v.Sent += r.up
	v.Received += r.down
	v.First = min(t, v.First)
	v.End = max(t+span, v.End)
	if !slices.Contains(v.Hosts, host) {
		if len(v.Hosts) < 32 {
			v.Hosts = append(v.Hosts, host)
		} else {
			v.Capped = true
		}
	}
}

// PrivacyIncidents returns an immutable seven-day sample. Page backwards
// across disjoint intervals so compaction between pages cannot duplicate
// bytes. Release the single SQLite reader between pages.
func (st *Store) PrivacyIncidents(ctx context.Context, id string, day int64) (model.PrivacyIncidents, error) {
	c := &st.incidents
	var empty model.PrivacyIncidents
	if !st.detailEnabled() {
		return empty, errors.New("detail unavailable")
	}
	// The previous panel may still be releasing the reader after a day
	// switch. Honour cancellation rather than reporting a transient failure.
	if !c.TryLock() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return empty, ctx.Err()
			case <-tick.C:
			}
			if c.TryLock() {
				break
			}
		}
	}
	defer c.Unlock()
	entry := &c.entries[(day/86400)&1]
	if entry.dataset == id && day == entry.report.Through && time.Now().Before(entry.expires) {
		return entry.report, nil
	}
	b := incidentBuilder{index: make(map[incidentKey]*model.ServiceDay)}
	b.Through = day
	cursor, start := day+86400, day-6*86400
	var d detailDecoder
	const maxIncidentRows = 500000
	count := 0
	for cursor > start {
		rows, err := st.reader.QueryContext(ctx, detailPage, id, start, cursor)
		if err != nil {
			return empty, err
		}
		n := 0
		for rows.Next() {
			var t, span int64
			var blob []byte
			if err := rows.Scan(&t, &span, &blob); err != nil {
				rows.Close()
				return empty, err
			}
			n++
			if t+span > cursor || (span != 60 && span != 900 && span != 3600) || t%span != 0 {
				b.Limited = true
				cursor = t
				continue
			}
			cursor = t
			raw, ok := d.read(blob)
			if !ok || !d.decode(raw, "", "") {
				b.Limited = true
				continue
			}
			if count+len(d.rows) > maxIncidentRows {
				b.Limited = true
				count = maxIncidentRows
				break
			}
			b.Minutes += int(span / 60)
			for _, r := range d.rows {
				b.add(r, t, span)
			}
			count += len(d.rows)
			if count >= maxIncidentRows {
				b.Limited = true
				break
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return empty, err
		}
		if n < 120 || count >= maxIncidentRows {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	entry.dataset = id
	entry.report = b.PrivacyIncidents
	entry.expires = time.Now().Add(time.Minute)
	return entry.report, nil
}
