package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"wirehound/internal/config"
	"wirehound/internal/model"
)

// ProviderChanges uses the daily report's existing comparison threshold.
// No database query, payload inspection, new finding or notification.
// Skip the optional annotation rather than delaying the capture writer.
func (st *Store) ProviderChanges(now time.Time) []model.ProviderChange {
	b := &st.book
	if !b.TryLock() {
		return nil
	}
	defer b.Unlock()
	day := b.today
	if day == nil || day.Partial || day.Day != now.UTC().Truncate(24*time.Hour).Unix() || len(day.Devices) > 64 {
		return nil
	}
	var out []model.ProviderChange
	for id, d := range day.Devices {
		if d == nil || d.Identity == "" || d.Limited || siteNamed(d) == 0 || len(d.Ads) < 3 || len(d.Ads) > 32 || len(d.ProviderHistory) > 7 {
			continue
		}
		var days []int
		for _, n := range d.ProviderHistory {
			if n >= 0 && n <= 32 {
				days = append(days, n)
			}
		}
		if len(days) < 3 {
			continue
		}
		slices.Sort(days)
		typical := days[len(days)/2]
		providers := map[string]bool{}
		for k, n := range d.Ads {
			if n > 0 {
				providers[adProvider(k)] = true
			}
		}
		count := len(providers)
		if count >= typical+3 && count >= 2*typical {
			out = append(out, model.ProviderChange{Key: id, IP: d.IP, Scope: d.Scope, Day: day.Day, Count: count, Typical: typical, Days: len(days)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count-a.Typical != b.Count-b.Typical {
			return a.Count-a.Typical > b.Count-b.Typical
		}
		return a.Key < b.Key
	})
	return out
}

// Keep comparisons consistent with the existing daily provider baseline.
// The provider counters are authoritative. Destinations only annotate them.
func providerDay(day *model.Daily, d *model.DailyDevice, fields bool) (model.ProviderDay, bool) {
	var result model.ProviderDay
	if d == nil || day == nil || d.Ads == nil || len(d.Ads) > 32 || day.First < day.Day || day.Last >= day.Day+86400 ||
		d.First < day.First || d.Last > day.Last || d.First > d.Last {
		return result, false
	}
	total := d.Up
	if !plus(&total, d.Down) || total == 0 || total > 1<<53-1 || d.Resolved > total {
		return result, false
	}
	legacy := legacyPeerMatches(d)
	result.Day, result.Named, result.Total = day.Day, d.Resolved, total
	if v := d.Visibility; !legacy && v != nil && v.Bytes == total && v.WireGuard <= total {
		result.Named = siteNamed(d)
		result.Total -= v.WireGuard
	}
	if result.Named == 0 || result.Named > result.Total {
		return model.ProviderDay{}, false
	}
	result.Limited = day.Partial || d.Limited || legacy
	result.Comparable = !result.Limited && d.Identity != "" && day.Last-day.First >= 20*3600 && activeHours(d) >= 12
	providers := make(map[string]*model.ProviderTotal)
	var listed, sent, received uint64
	for k, n := range d.Ads {
		name := adProvider(k)
		if name == "" || len(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 || n == 0 ||
			!plus(&listed, n) || listed > result.Named {
			return model.ProviderDay{}, false
		}
		p := providers[name]
		if p == nil {
			p = &model.ProviderTotal{Name: name, Sent: new(uint64)}
			providers[name] = p
		}
		p.Total += n
		if up, ok := d.AdUploads[k]; !ok {
			p.Sent = nil
		} else if up > n || !plus(&sent, up) || sent > d.Up || !plus(&received, n-up) || received > d.Down {
			return model.ProviderDay{}, false
		} else if p.Sent != nil {
			*p.Sent += up
		}
	}
	if validAdDestinations(d, day.Day) {
		for _, dest := range d.AdDestinations {
			p := providers[dest.Provider]
			if p == nil {
				continue
			}
			if p.First == 0 || dest.First < p.First {
				p.First = dest.First
			}
			p.Last = max(p.Last, dest.Last)
			if fields {
				for _, name := range dest.Fields {
					if !slices.Contains(p.Fields, name) {
						p.Fields = append(p.Fields, name)
					}
				}
			}
		}
	}
	for _, p := range providers {
		slices.Sort(p.Fields)
		result.Providers = append(result.Providers, *p)
	}
	sort.Slice(result.Providers, func(i, j int) bool {
		a, b := result.Providers[i], result.Providers[j]
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Name < b.Name
	})
	return result, true
}

// Use all three identity checks. A shared address, a new lease or a record
// without hardware evidence is never enough for a cross-day comparison.
type privacyAnchor struct {
	device, identity, scope, ip string
}

func (a privacyAnchor) token(dataset string) string {
	if a.device == "" || a.identity == "" || a.scope == "" || a.ip == "" {
		return ""
	}
	return key("provider-history-1", dataset, a.device, a.identity, a.scope, a.ip)
}

func (a privacyAnchor) match(d *model.DailyDevice) bool {
	return d != nil && a.identity != "" && d.Identity == a.identity && d.Scope == a.scope && d.IP == a.ip
}

func (b *dailyBook) anchor(stamp int64, device string) (privacyAnchor, int64) {
	b.Lock()
	defer b.Unlock()
	if b.today == nil {
		return privacyAnchor{}, 0
	}
	oldest := b.today.Day - int64(max(0, min(7, b.retention)))*86400
	if stamp < oldest {
		return privacyAnchor{}, 0
	}
	for _, day := range []*model.Daily{b.today, b.previous} {
		if day != nil && day.Day == stamp {
			if d := day.Devices[device]; d != nil && d.Identity != "" && d.IP != "" && d.Scope != "" {
				return privacyAnchor{device, d.Identity, d.Scope, d.IP}, oldest
			}
		}
	}
	return privacyAnchor{}, 0
}

// Inspect only one device under the writer lock, never perform disk I/O there.
func (b *dailyBook) pastProviderDay(stamp int64, a privacyAnchor, fields bool) (model.ProviderDay, bool, bool) {
	b.Lock()
	defer b.Unlock()
	for _, day := range []*model.Daily{b.today, b.previous} {
		if day != nil && day.Day == stamp {
			if d := day.Devices[a.device]; a.match(d) {
				v, ok := providerDay(day, d, fields)
				return v, ok, true
			}
			return model.ProviderDay{}, false, true
		}
	}
	return model.ProviderDay{}, false, false
}

// PrivacyHistory is an explicit read. Select at most six recent closed days
// plus older saved summaries for the 30-day view. Do not combine sources.
func (st *Store) PrivacyHistory(ctx context.Context, device string, stamp int64, days int, fields bool) ([]model.ProviderDay, error) {
	id := st.settings.ReceiverDataset
	if id == "" || stamp < 30*86400 || stamp%86400 != 0 || (days != 7 && days != 30) || days == 30 && !st.detailEnabled() {
		return nil, errors.New("unsupported history")
	}
	anchor, oldest := st.book.anchor(stamp, device)
	token := anchor.token(id)
	if token == "" {
		return nil, errors.New("device unavailable")
	}
	archive := days == 30 && config.CheckDir(st.archiveDir()) == nil
	out := make([]model.ProviderDay, 0, days-1)
	for age := 1; age < days; age++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t := stamp - int64(age)*86400
		if t >= oldest {
			v, ok, live := st.book.pastProviderDay(t, anchor, fields)
			if live {
				if ok {
					out = append(out, v)
				}
				continue
			}
			day := readDay(ctx, st.reader, id, t)
			if day != nil {
				if d := day.Devices[device]; anchor.match(d) {
					if v, ok := providerDay(day, d, fields); ok {
						out = append(out, v)
					}
				}
				continue
			}
		}
		if archive {
			if v, ok := st.archivedProviderDay(t, token, anchor); ok {
				out = append(out, v)
			}
		}
	}
	return out, ctx.Err()
}

func (st *Store) archivedProviderDay(stamp int64, token string, anchor privacyAnchor) (model.ProviderDay, bool) {
	date := time.Unix(stamp, 0).UTC().Format(time.DateOnly)
	raw, e := archiveRead(filepath.Join(st.archiveDir(), date), archiveDayBytes)
	var saved struct {
		Date    string
		Privacy []model.SavedPrivacy
	}
	if e != nil || json.Unmarshal(raw, &saved) != nil || saved.Date != date || !validSavedPrivacy(saved.Privacy, stamp) {
		return model.ProviderDay{}, false
	}
	for _, d := range saved.Privacy {
		if d.Key == token && token != "" && d.Scope == anchor.scope && d.IP == anchor.ip {
			return d.ProviderDay, true
		}
	}
	return model.ProviderDay{}, false
}

const savedProviders = 6

// Never accept private types from an archive, including in a hand-edited file.
func validSavedPrivacy(rows []model.SavedPrivacy, stamp int64) bool {
	if len(rows) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, d := range rows {
		if d.Day != stamp || d.Total > 1<<53-1 || d.Named == 0 || d.Named > d.Total || d.Limited && d.Comparable ||
			len(d.Providers) > savedProviders || len(d.Scope) > 64 || len(d.IP) > 64 ||
			d.Key != "" && (seen[d.Key] || len(d.Key) != 64) {
			return false
		}
		seen[d.Key] = true
		var sum uint64
		names := map[string]bool{}
		for _, p := range d.Providers {
			if p.Name == "" || len(p.Name) > 64 || names[p.Name] || strings.IndexFunc(p.Name, unicode.IsControl) >= 0 ||
				p.Fields != nil || p.Total == 0 || !plus(&sum, p.Total) || sum > d.Named || p.Sent != nil && *p.Sent > p.Total ||
				(p.First != 0 || p.Last != 0) && (p.First < stamp || p.Last < p.First || p.Last >= stamp+86400) {
				return false
			}
			names[p.Name] = true
		}
	}
	return true
}

// A delayed checkpoint can leave yesterday's database copy behind the
// in-memory report. Project one source only and never hold the lock for I/O.
func (st *Store) archivePrivacy(ctx context.Context, stamp int64) []model.SavedPrivacy {
	b := &st.book
	b.Lock()
	var snapshot *model.Daily
	for _, day := range []*model.Daily{b.today, b.previous} {
		if day != nil && day.Day == stamp {
			snapshot = copyDaily(day)
			break
		}
	}
	b.Unlock()
	id := st.settings.ReceiverDataset
	if snapshot == nil {
		snapshot = readDay(ctx, st.reader, id, stamp)
	}
	return savedPrivacy(snapshot, id)
}

func savedPrivacy(day *model.Daily, dataset string) []model.SavedPrivacy {
	if day == nil || len(day.Devices) > 64 {
		return nil
	}
	var rows []model.SavedPrivacy
	for id, d := range day.Devices {
		v, ok := providerDay(day, d, false)
		if !ok || len(d.Scope) > 64 || len(d.IP) > 64 {
			continue
		}
		if len(v.Providers) > savedProviders {
			v.Providers = v.Providers[:savedProviders]
			v.Limited = true
			v.Comparable = false
		}
		a := privacyAnchor{id, d.Identity, d.Scope, d.IP}
		rows = append(rows, model.SavedPrivacy{Key: a.token(dataset), Scope: d.Scope, IP: d.IP, ProviderDay: v})
	}
	sort.Slice(rows, func(i, j int) bool {
		x, y := rows[i], rows[j]
		if x.Scope != y.Scope {
			return x.Scope < y.Scope
		}
		if x.IP != y.IP {
			return x.IP < y.IP
		}
		return x.Key < y.Key
	})
	return rows
}
