package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
)

// Independent of the hot database. Grow on demand, leaving space for SQLite,
// its journal and the operating system. A date is one immutable UTC report.
const archiveDayBytes int64 = 128 << 10
const archiveDays = 3650

type archiveState struct {
	sync.Mutex
	next    time.Time
	warning string
}

func (st *Store) archiveDir() string {
	return filepath.Join(st.dir, fmt.Sprintf("days-%x", sha256.Sum256([]byte(st.settings.ReceiverDataset))))
}
func archiveWrite(path string, raw []byte) error {
	if int64(len(raw)) > archiveDayBytes {
		return errors.New("report too large")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".report-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func archiveRead(path string, limit int64) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > limit || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid report")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(raw)) > limit {
		return nil, errors.New("oversize report")
	}
	return raw, e
}
func (st *Store) archivePlan() (int, error) {
	path := st.archiveDir()
	if err := config.CheckDir(path); err != nil {
		return 0, err
	}
	b, err := archiveRead(filepath.Join(path, "days"), 8)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 || n > archiveDays {
		return 0, errors.New("invalid archive plan")
	}
	return n, nil
}
func (st *Store) archiveCapacity() int {
	free, e := config.FreeBytes(st.dir)
	if e != nil {
		return 0
	}
	// Reserve the entire configured live budget plus at least 512 MiB.
	return int(min(archiveDays, max(0, free-st.budget-(512<<20))/(archiveDayBytes+4096)))
}
func (st *Store) archiveDates() ([]string, error) {
	dir, e := os.Open(st.archiveDir())
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	names, e := dir.Readdirnames(archiveDays + 32)
	if e != nil && e != io.EOF {
		return nil, e
	}
	var dates []string
	for _, name := range names {
		if _, err := time.Parse(time.DateOnly, name); err == nil {
			dates = append(dates, name)
		}
	}
	slices.Sort(dates)
	slices.Reverse(dates)
	return dates, nil
}

// Archive uses -1 for reads, 0 to stop future writes, positive days to opt in.
func (st *Store) Archive(days int, date string) (model.ArchiveInfo, error) {
	var out model.ArchiveInfo
	if !st.detailEnabled() || st.settings.ReceiverDataset == "" || days < -1 || days > archiveDays {
		return out, errors.New("unsupported archive")
	}
	a := &st.archive
	a.Lock()
	defer a.Unlock()
	n, e := st.archivePlan()
	if e != nil {
		return out, e
	}
	out.Dates, e = st.archiveDates()
	if e != nil {
		return out, e
	}
	out.BytesPerDay = archiveDayBytes
	out.Capacity = min(archiveDays, st.archiveCapacity()+len(out.Dates))
	if days >= 0 {
		if days > out.Capacity {
			return out, errors.New("insufficient archive space")
		}
		if e = os.MkdirAll(st.archiveDir(), 0700); e != nil {
			return out, e
		}
		if e = archiveWrite(filepath.Join(st.archiveDir(), "days"), []byte(strconv.Itoa(days))); e != nil {
			return out, e
		}
		n = days
		a.next = time.Time{}
		a.warning = ""
	}
	out.Days = n
	if free, err := config.FreeBytes(st.dir); err == nil && free >= 0 {
		out.FreeBytes = &free
	}
	out.ReserveBytes = st.budget + (512 << 20) + int64(max(0, n-len(out.Dates)))*(archiveDayBytes+4096)
	out.Backups = backupInventory("/var/run/wirehound-upgrade", 0)
	out.Warning = a.warning
	if date != "" {
		if !slices.Contains(out.Dates, date) {
			return out, errors.New("day unavailable")
		}
		raw, e := archiveRead(filepath.Join(st.archiveDir(), date), archiveDayBytes)
		if e != nil {
			return out, e
		}
		var day model.DailyArchive
		if json.Unmarshal(raw, &day) != nil || day.Date != date {
			return out, errors.New("invalid archive")
		}
		stamp, err := time.Parse(time.DateOnly, date)
		if err != nil || !validSavedPrivacy(day.Privacy, stamp.Unix()) {
			day.Privacy = nil
		}
		for i := range day.Privacy {
			day.Privacy[i].Key = ""
		}
		if err != nil || !validWatches(day.Watches, stamp.Unix()) {
			day.Watches = nil
			day.WatchLimited = true
		}
		out.Day = &day
	}
	return out, nil
}

func (st *Store) archiveTick(ctx context.Context, now time.Time) {
	a := &st.archive
	if !a.TryLock() {
		return
	}
	defer a.Unlock()
	if now.Before(a.next) {
		return
	}
	a.next = now.Add(time.Minute)
	days, e := st.archivePlan()
	if e != nil {
		a.warning = "Cannot read archive settings"
		return
	}
	if days == 0 {
		a.next = now.Add(time.Hour)
		return
	}
	dates, e := st.archiveDates()
	if e != nil {
		a.warning = "Cannot list saved days"
		return
	}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, -days).Format(time.DateOnly)
	saved := map[string]bool{}
	for _, date := range dates {
		if date < first {
			if os.Remove(filepath.Join(st.archiveDir(), date)) != nil {
				a.warning = "Cannot expire old reports"
				return
			}
		} else {
			saved[date] = true
		}
	}
	if st.archiveCapacity() < 1 {
		a.warning = "Paused to protect free disk space"
		return
	}
	a.warning = ""
	// Backfill at most one closed day per minute, newest first. No raw flow scans.
	for i := 1; i <= min(days, 30); i++ {
		start := today.AddDate(0, 0, -i)
		date := start.Format(time.DateOnly)
		if saved[date] || now.Before(start.Add(24*time.Hour+5*time.Minute)) {
			continue
		}
		work, cancel := context.WithTimeout(ctx, 2*time.Second)
		var present bool
		e = st.reader.QueryRowContext(work, "SELECT EXISTS(SELECT 1 FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?)", st.settings.ReceiverDataset, start.Unix(), start.Unix()+86400).Scan(&present)
		if e != nil {
			cancel()
			a.warning = "Summary reader busy. Retrying shortly."
			return
		}
		if !present {
			cancel()
			continue
		}
		report, e := st.dailyReport(work, start)
		cancel()
		if e != nil {
			a.warning = "Could not read summaries. Retrying shortly."
			return
		}
		if report.Minutes == 0 {
			continue
		}
		raw, e := encodeReport(report)
		if e != nil || archiveWrite(filepath.Join(st.archiveDir(), date), raw) != nil {
			a.warning = "Could not save daily report"
			return
		}
		return
	}
	a.next = now.Add(time.Hour)
}
func (st *Store) dailyReport(ctx context.Context, start time.Time) (model.DailyArchive, error) {
	out := model.DailyArchive{Date: start.Format(time.DateOnly)}
	id := st.settings.ReceiverDataset
	var total, detail group
	var tables [3]map[string]*group
	for i := range tables {
		tables[i] = make(map[string]*group)
	}
	var decoder detailDecoder
	var n big.Int
	for i := 0; i < 24; i++ {
		t := start.Add(time.Duration(i) * time.Hour)
		h := group{name: t.Format("15:04")}
		rows, e := st.reader.QueryContext(ctx, "SELECT up,down FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?", id, t.Unix(), t.Unix()+3600)
		if e != nil {
			return out, e
		}
		seen := false
		for rows.Next() {
			var u, d string
			if e = rows.Scan(&u, &d); e != nil {
				rows.Close()
				return out, e
			}
			if _, ok := n.SetString(u, 10); !ok {
				rows.Close()
				return out, errors.New("invalid upload")
			}
			h.add("upload", &n)
			if _, ok := n.SetString(d, 10); !ok {
				rows.Close()
				return out, errors.New("invalid download")
			}
			h.add("download", &n)
			out.Minutes++
			seen = true
		}
		rows.Close()
		if rows.Err() != nil {
			return out, rows.Err()
		}
		if !seen {
			continue
		}
		total.add("upload", &h.up)
		total.add("download", &h.down)
		out.Hours = append(out.Hours, h.row())
		rows, e = st.reader.QueryContext(ctx, "SELECT body FROM history_parts WHERE dataset=? AND stamp>=? AND stamp<?", id, t.Unix(), t.Unix()+3600)
		if e != nil {
			return out, e
		}
		for rows.Next() {
			var body []byte
			if e = rows.Scan(&body); e != nil {
				rows.Close()
				return out, e
			}
			raw, ok := decoder.read(body)
			if !ok || !decoder.decode(raw, "", "") {
				out.Partial = true
				continue
			}
			for _, r := range decoder.rows {
				app := string(r.fields[3])
				if app == "" || app == "Unknown" {
					app = string(r.fields[2])
				}
				for j, name := range []string{string(r.fields[1]), app, string(r.fields[4])} {
					if name == "" || len(name) > 256 {
						name = "Unknown"
					}
					g := tables[j][name]
					if g == nil {
						if len(tables[j]) >= 2048 {
							out.Partial = true
							continue
						}
						g = &group{name: name}
						tables[j][name] = g
					}
					g.add("upload", n.SetUint64(r.up))
					g.add("download", n.SetUint64(r.down))
				}
				detail.add("upload", n.SetUint64(r.up))
				detail.add("download", n.SetUint64(r.down))
			}
		}
		rows.Close()
		if rows.Err() != nil {
			return out, rows.Err()
		}
	}
	out.Total = total.row()
	out.Partial = out.Partial || detail.up.Cmp(&total.up) != 0 || detail.down.Cmp(&total.down) != 0
	for i, name := range []string{"Devices", "Applications", "Remote peers"} {
		var b leaderboard
		for _, g := range tables[i] {
			b.finish(g)
		}
		if len(tables[i]) > 0 {
			out.Rankings = append(out.Rankings, b.rows(name))
		}
	}
	out.Privacy = st.archivePrivacy(ctx, start.Unix())
	out.Watches, out.WatchLimited = st.savedWatches(ctx, start)
	return out, nil
}
