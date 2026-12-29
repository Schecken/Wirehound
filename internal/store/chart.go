package store

import (
	"context"
	"errors"
	"time"

	"wirehound/internal/model"
)

// Match only a named application's family, never a shared provider estimate,
// transport or port. Other includes unclassified bytes.
func chartCategory(app string, video, social *uint64) *uint64 {
	switch app {
	case "Netflix", "YouTube", "Disney+", "Twitch", "Hulu", "Prime Video", "Vimeo", "Max", "Apple TV+", "Peacock":
		return video
	case "Facebook", "Instagram", "TikTok", "Snapchat", "Snap", "X", "Twitter", "Reddit", "LinkedIn", "Pinterest", "Threads", "Bluesky":
		return social
	}
	return nil
}

func recordBreakdown(d *model.DailyDevice, hour int64, app string, a activityDelta) {
	b := d.Breakdown
	if b == nil {
		return
	}
	// d.Hours[hour] was already incremented without overflow.
	if a.upload {
		b.Up[hour] += a.size
	}
	if category := chartCategory(app, &b.Video[hour], &b.Social[hour]); category != nil {
		*category += a.size
	}
}

func validBreakdown(d *model.DailyDevice) bool {
	b := d.Breakdown
	if !b.Available() {
		return false
	}
	var up, down uint64
	for i, total := range d.Hours {
		if b.Video[i] > total || b.Social[i] > total-b.Video[i] || b.Up[i] > total || !plus(&up, b.Up[i]) || !plus(&down, total-b.Up[i]) {
			return false
		}
	}
	return up == d.Up && down == d.Down
}

func chartDevice(d *model.DailyDevice) model.ChartDevice {
	c := model.ChartDevice{Identity: d.Identity, AddressKey: d.AddressKey, Hours: d.Hours, Up: d.Up, Down: d.Down, Limited: d.Limited}
	if validBreakdown(d) {
		sample := *d.Breakdown
		for i := range d.Hours {
			if !plus(&c.Video, sample.Video[i]) || !plus(&c.Social, sample.Social[i]) {
				return c
			}
		}
		c.Breakdown = &sample
		c.Categories = true
	} else if d.Apps != nil && len(d.Apps) <= 32 {
		// Legacy summaries support only whole-day categories, and using retained
		// app labels. Unclassified bytes remain in Other, including capped apps.
		var named uint64
		for app, n := range d.Apps {
			if !plus(&named, n) {
				return c
			}
			if category := chartCategory(app, &c.Video, &c.Social); category != nil {
				*category += n
			}
		}
		c.Categories = named <= d.Named && d.Named <= d.Up+d.Down && d.Up+d.Down >= d.Up
		if !c.Categories {
			c.Video, c.Social = 0, 0
		}
	}
	return c
}

func chartDay(d *model.Daily) model.ChartDay {
	c := model.ChartDay{Day: d.Day, Partial: d.Partial, Devices: make(map[string]model.ChartDevice, len(d.Devices))}
	for key, item := range d.Devices {
		c.Devices[key] = chartDevice(item)
	}
	return c
}

// ChartWeek projects seven days plus a comparison day without mutating the
// live book or returning hostnames, addresses, or per-service records.
func (st *Store) ChartWeek(ctx context.Context, id string, now time.Time) ([]model.ChartDay, error) {
	if id == "" || id != st.settings.ReceiverDataset {
		return nil, errors.New("live dataset required")
	}
	today := now.UTC().Truncate(24 * time.Hour).Unix()
	oldest := today - int64(max(0, min(7, st.settings.History.Days)))*86400
	live := make(map[int64]model.ChartDay, 2)
	b := &st.book
	b.Lock()
	for _, d := range []*model.Daily{b.today, b.previous} {
		if d != nil && d.Day >= oldest && d.Day <= today {
			live[d.Day] = chartDay(d)
		}
	}
	b.Unlock()
	days := make([]model.ChartDay, 0, 8)
	for stamp := today; stamp >= oldest; stamp -= 86400 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		day, ok := live[stamp]
		if !ok {
			d, err := loadDay(ctx, st.reader, id, stamp)
			if err != nil {
				return nil, err
			}
			if d == nil {
				continue
			}
			day = chartDay(d)
		}
		if err := st.chartDirections(ctx, id, &day); err != nil {
			return nil, err
		}
		days = append(days, day)
	}
	return days, ctx.Err()
}

// For old days without per-device directions, the network minute ledger
// is usable only if both directions and every hourly total match exactly.
func (st *Store) chartDirections(ctx context.Context, id string, day *model.ChartDay) error {
	if day.Partial || len(day.Devices) == 0 {
		return nil
	}
	var up, down, hours [24]uint64
	var sent, received uint64
	legacy := false
	for _, d := range day.Devices {
		if !plus(&sent, d.Up) || !plus(&received, d.Down) {
			return nil
		}
		for i, n := range d.Hours {
			if !plus(&hours[i], n) {
				return nil
			}
			if d.Breakdown != nil {
				up[i] += d.Breakdown.Up[i]
				down[i] += n - d.Breakdown.Up[i]
			} else {
				legacy = true
			}
		}
	}
	if legacy {
		up, down = [24]uint64{}, [24]uint64{}
		rows, err := st.reader.QueryContext(ctx, "SELECT stamp,CASE WHEN length(up)<=20 THEN up END,CASE WHEN length(down)<=20 THEN down END FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<? LIMIT 1441", id, day.Day, day.Day+86400)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var stamp int64
			var u, v uint64
			if err := rows.Scan(&stamp, &u, &v); err != nil {
				return err
			}
			if stamp%60 != 0 {
				return nil
			}
			i := (stamp - day.Day) / 3600
			if !plus(&up[i], u) || !plus(&down[i], v) {
				return nil
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for i, total := range hours {
		if up[i] > total || down[i] != total-up[i] || up[i] > sent || down[i] > received {
			return nil
		}
		sent -= up[i]
		received -= down[i]
	}
	if sent == 0 && received == 0 {
		day.HourUp = &up
		day.HourDown = &down
	}
	return nil
}
