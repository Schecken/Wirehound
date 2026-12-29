package store

import (
	"context"

	"wirehound/internal/model"
)

const minCountryDays = 3

// Keep only the data needed for this country. No device or identity key
// leaves the store, and no reference into a mutable daily book survives.
type countryDevice struct {
	key, identity    string
	first, last      int64
	hours            [24]bool
	seen, comparable bool
}

type countryDay map[[2]string]countryDevice

func projectCountryDay(day *model.Daily, code string, clients map[[2]string]bool) countryDay {
	if day == nil || day.Partial || day.First < day.Day || day.Last < day.First ||
		day.Last >= day.Day+86400 || len(day.Devices) > 64 {
		return nil
	}
	out := make(countryDay)
	for id, d := range day.Devices {
		if d == nil {
			return nil
		}
		address := [2]string{d.Scope, d.IP}
		if !clients[address] {
			continue
		}
		// Reserve even an unknown or limited occupant. A second occupant
		// makes the address ambiguous regardless of map iteration order.
		_, occupied := out[address]
		out[address] = countryDevice{}
		if occupied || id == "" || d.Identity == "" || d.Limited || len(d.Countries) > 32 ||
			d.First < day.First || d.Last > day.Last || d.Last < d.First {
			continue
		}
		v := countryDevice{key: id, identity: d.Identity, first: d.First, last: d.Last, seen: d.Countries[code] > 0}
		if v.seen {
			for hour, n := range d.Hours {
				v.hours[hour] = n > 0
			}
		}
		if day.Last-day.First >= 20*3600 && activeHours(d) >= 12 {
			// An empty or unlocated sample is not a measured absence.
			for country, n := range d.Countries {
				if n > 0 && watchCode.MatchString(country) {
					v.comparable = true
					break
				}
			}
		}
		out[address] = v
	}
	return out
}

// Use the same retention anchor as checkpointBook, including after replay.
// Project the two live days while locked, then load older days without it.
func (b *dailyBook) countrySnapshot(code string, clients map[[2]string]bool) (int64, int64, map[int64]countryDay) {
	b.Lock()
	defer b.Unlock()
	if b.today == nil || b.retention < 0 || b.today.Day < 0 || b.today.Day%86400 != 0 {
		return 0, 0, nil
	}
	today := b.today.Day
	oldest := today - int64(min(7, b.retention))*86400
	days := map[int64]countryDay{today: projectCountryDay(b.today, code, clients)}
	if prev := b.previous; prev != nil && prev.Day >= oldest && prev.Day < today {
		days[prev.Day] = projectCountryDay(prev, code, clients)
	}
	return today, oldest, days
}

func (st *Store) countryBaselines(ctx context.Context, dataset, code string, clients map[[2]string]bool, series []*countrySeries) map[int64]countryDay {
	if len(series) == 0 || dataset != st.settings.ReceiverDataset {
		return nil
	}
	today, oldest, live := st.book.countrySnapshot(code, clients)
	if live == nil {
		return nil
	}
	anchors := make(map[int64][]*countrySeries)
	for _, s := range series {
		stamp := s.latest / 86400 * 86400
		if s.latest > 0 && stamp <= today && stamp-oldest >= minCountryDays*86400 {
			anchors[stamp] = append(anchors[stamp], s)
		}
	}
	type comparison struct {
		address       [2]string
		key, identity string
		groups        []*model.CountryGroup
		result        model.CountryBaseline
	}
	var active []*comparison
	// Visit each retained day at most once across the entire response.
	// Count older observations before adding anchors for this day.
	for stamp := today; stamp >= oldest; stamp -= 86400 {
		if len(active) == 0 && len(anchors[stamp]) == 0 {
			continue
		}
		day, ok := live[stamp]
		if !ok {
			day = projectCountryDay(readDay(ctx, st.reader, dataset, stamp), code, clients)
			live[stamp] = day
		}
		if ctx.Err() != nil {
			return nil
		}
		for _, c := range active {
			d := day[c.address]
			if d.comparable && d.key == c.key && d.identity == c.identity {
				c.result.Days++
				if d.seen {
					c.result.Seen++
				}
			}
		}
		// Many endpoints can share a device and day. Check each match
		// time separately, then count its device's history only once.
		selected := make(map[[2]string]*comparison)
		for _, s := range anchors[stamp] {
			address := [2]string{s.group.Scope, s.group.Client}
			d := day[address]
			if !d.seen || s.latest < d.first || s.latest > d.last || !d.hours[(s.latest-stamp)/3600] {
				continue
			}
			c := selected[address]
			if c == nil {
				c = &comparison{address: address, key: d.key, identity: d.identity, result: model.CountryBaseline{Day: stamp}}
				selected[address] = c
				active = append(active, c)
			}
			c.groups = append(c.groups, &s.group)
		}
	}
	for _, c := range active {
		if c.result.Days >= minCountryDays {
			for _, group := range c.groups {
				result := c.result
				group.Baseline = &result
			}
		}
	}
	// Reuse these bounded projections for device comparisons. Never fetch
	// an extra historical day just to decide if a pattern is reusable.
	return live
}
