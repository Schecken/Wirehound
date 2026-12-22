package store

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"math/bits"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

const pulseSchema = `CREATE TABLE IF NOT EXISTS budget_day(dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE,day INTEGER, body BLOB, PRIMARY KEY(dataset,day)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_day(dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE, day INTEGER, body BLOB NOT NULL, PRIMARY KEY(dataset,day)) WITHOUT ROWID;`

type activityDelta struct {
	at                                                              int64
	scope, ip, peer, name, mac, app, domain, country, proto, reason string
	port                                                            uint16
	upload                                                          bool
	size                                                            uint64
}

type dailyBook struct {
	retention int
	sync.Mutex
	today, previous *model.Daily
	dirty           bool
	previousDirty   bool
	cadence         map[[2]string]rhythm
	pending         map[string]notice
	emitted         map[string]bool
}
type notice struct {
	Rule                   int
	Title, Scope, IP, Peer string
	At                     int64
}
type rhythm struct {
	last, period int64
	count        int
}

func daily(stamp int64) *model.Daily {
	return &model.Daily{Day: stamp, Devices: map[string]*model.DailyDevice{}}
}
func readDay(ctx context.Context, db *sql.DB, id string, stamp int64) *model.Daily {
	var raw []byte
	if db.QueryRowContext(ctx, "SELECT body FROM device_day WHERE dataset=? AND day=? AND length(body)<=131072", id, stamp).Scan(&raw) != nil {
		return nil
	}
	z, e := zlib.NewReader(bytes.NewReader(raw))
	if e != nil {
		return nil
	}
	defer z.Close()
	p, e := io.ReadAll(io.LimitReader(z, 2<<20))
	var d model.Daily
	if e != nil || json.Unmarshal(p, &d) != nil || d.Day != stamp || d.Devices == nil || len(d.Devices) > 64 {
		return nil
	}
	for _, v := range d.Devices {
		if v == nil || v.Apps == nil || v.Ads == nil || v.Countries == nil || v.Ports == nil || v.Domains == nil || v.VPN == nil {
			return nil
		}
	}
	return &d
}

func (st *Store) startBook(ctx context.Context) {
	id := st.settings.ReceiverDataset
	if id == "" {
		return
	}
	st.book.retention = min(7, st.settings.History.Days)
	var stamp int64
	if st.reader.QueryRowContext(ctx, "SELECT max(day) FROM device_day WHERE dataset=?", id).Scan(&stamp) == nil {
		st.book.today = readDay(ctx, st.reader, id, stamp)
		st.book.previous = readDay(ctx, st.reader, id, stamp-86400)
	}
}

// Group by the locally recognised family. Keep the hostname as the evidence.
func family(app, domain string) string {
	if domain == "Unknown" {
		domain = ""
	}
	switch {
	case strings.HasSuffix(domain, ".bamgrid.com") || domain == "bamgrid.com" || strings.HasSuffix(domain, ".disneyplus.com"):
		return "Disney+"
	case strings.HasSuffix(domain, ".nflxvideo.net"):
		return "Netflix"
	case strings.HasSuffix(domain, ".googlevideo.com"):
		return "YouTube"
	case strings.HasSuffix(domain, ".finance.yahoo.com"):
		return "Yahoo Finance"
	}
	if identified(app) {
		return app
	}
	return ""
}
func plus(v *uint64, n uint64) bool {
	if n > ^uint64(0)-*v {
		return false
	}
	*v += n
	return true
}
func addMetric(d *model.DailyDevice, items map[string]uint64, k string, n uint64) {
	if k == "" || k == "Unknown" || k == "Unlocated" {
		return
	}
	v, ok := items[k]
	if !ok && (len(items) >= 32 || len(k) > 96) || !plus(&v, n) {
		d.Limited = true
		return
	}
	items[k] = v
}

// One count per previous UTC day. Missing coverage must never become a zero.
func providerHistory(prior *model.Daily, stamp int64, id, identity string, limit int) []int {
	if limit < 1 || limit > 7 || identity == "" || prior == nil || prior.Day != stamp-86400 {
		return nil
	}
	prev := prior.Devices[id]
	if prev == nil || prev.Identity != identity {
		return nil
	}
	history := []int{-1}
	if !prior.Partial && !prev.Limited && prior.Last-prior.First >= 72000 && activeHours(prev) >= 12 && prev.Resolved > 0 {
		names := make(map[string]struct{}, len(prev.Ads))
		for name := range prev.Ads {
			provider, _, _ := strings.Cut(name, " · ")
			names[provider] = struct{}{}
		}
		history[0] = len(names)
	}
	return append(history, prev.ProviderHistory[:min(limit-1, len(prev.ProviderHistory))]...)
}

func (b *dailyBook) observe(events []activityDelta, ads policy.AdList, dataset string, partial bool) {
	if len(events) == 0 {
		return
	}
	b.Lock()
	defer b.Unlock()
	if b.pending == nil {
		b.pending = map[string]notice{}
		b.cadence = map[[2]string]rhythm{}
	}
	var last [3]string
	var previousProto, portLabel string
	var previousPort uint16
	var id string
	for _, a := range events {
		if a.at <= 0 || a.at > 9223372036 || a.size == 0 {
			continue
		}
		stamp := a.at / 86400 * 86400
		if b.today == nil || stamp > b.today.Day {
			b.previous = b.today
			b.previousDirty = b.dirty
			b.today = daily(stamp)
			b.cadence = map[[2]string]rhythm{}
			b.emitted = map[string]bool{}
		}
		day := b.today
		if partial {
			day.Partial = true
		}
		if day.Day != stamp {
			if b.previous == nil || b.previous.Day != stamp {
				continue
			}
			day = b.previous
			b.previousDirty = true
		} else {
			b.dirty = true
		}
		if day.First == 0 || a.at < day.First {
			day.First = a.at
		}
		day.Last = max(day.Last, a.at)
		// Separate observed hardware even on the same IP. A missing hardware
		// identifier is its own series, never a match to an earlier occupant.
		who := [3]string{a.scope, a.ip, a.mac}
		if who != last || id == "" {
			id = key(a.scope, a.ip, a.mac)
			last = who
		}
		d := day.Devices[id]
		if d == nil {
			if len(day.Devices) >= 64 {
				day.Partial = true
				continue
			}
			d = &model.DailyDevice{Scope: a.scope, IP: a.ip, First: a.at, Apps: map[string]uint64{}, Ads: map[string]uint64{}, Countries: map[string]uint64{}, Ports: map[string]uint64{}, Domains: map[string]string{}, VPN: map[string]*model.VPNActivity{}}
			if a.mac != "" {
				d.Identity = key(a.scope, a.mac)
				d.ProviderHistory = providerHistory(b.previous, stamp, id, d.Identity, b.retention)
			}
			day.Devices[id] = d
			d.AddressKey = model.AddressKey(dataset, a.scope, a.ip)
		}
		d.First = min(d.First, a.at)
		if a.at >= d.Last && a.name != "" && a.name != d.Name && len(a.name) <= 128 {
			d.Previous, d.Name = d.Name, a.name
		}
		d.Last = max(d.Last, a.at)
		n := &d.Down
		if a.upload {
			n = &d.Up
		}
		if !plus(n, a.size) || !plus(&d.Hours[(a.at-stamp)/3600], a.size) {
			d.Limited = true
			continue
		}
		app := family(a.app, a.domain)
		// Historical hints are separate from named traffic and can never trigger rules.
		if d.Evidence == nil {
			d.Evidence = make(map[string]uint64)
		}
		method, confidence := identification(a.reason, a.app, a.domain)
		evidence := "Transport only"
		if app != "" || a.domain != "" && a.domain != "Unknown" {
			evidence = confidence
			if confidence == "Observed" {
				evidence = method
			}
		} else if d.Identity != "" && a.peer != "" && day == b.today && b.previous != nil && b.previous.Day == stamp-86400 {
			if prev := b.previous.Devices[id]; prev != nil && prev.Identity == d.Identity {
				link := prev.Associations[a.peer]
				if now := d.Associations[a.peer]; link != nil && (now == nil || !now.Shared && now.Domain == link.Domain) && !link.Shared && link.Confidence == "Observed" && link.Count >= 2 && a.at >= link.Last && a.at-link.Last < 86400 {
					if prior := prev.Domains[link.Domain]; prior != "" {
						if d.Hints == nil {
							d.Hints = make(map[string]uint64)
						}
						addMetric(d, d.Hints, prior, a.size)
					}
				}
			}
		}
		addMetric(d, d.Evidence, evidence, a.size)
		if app != "" {
			plus(&d.Named, a.size)
			addMetric(d, d.Apps, app, a.size)
		}
		if a.domain != "" && a.domain != "Unknown" {
			if len(a.domain) <= 253 && a.peer != "" {

				if confidence == "Observed" || confidence == "Probable" {
					if d.Associations == nil {
						d.Associations = map[string]*model.Association{}
					}
					link := d.Associations[a.peer]
					if link == nil && len(d.Associations) < 24 {
						link = &model.Association{Domain: a.domain}
						d.Associations[a.peer] = link
					}
					if link != nil {
						if link.Domain != a.domain {
							link.Shared = true
						} else {
							link.Count++
							link.Last = max(link.Last, a.at)
							if link.Confidence != "Observed" {
								link.Method = method
								link.Confidence = confidence
							}
						}
					}
				}
			}
			plus(&d.Resolved, a.size)
			if ad, ok := ads.Lookup(a.domain); ok {
				name := ad.Provider + " · " + ad.Category
				addMetric(d, d.Ads, name, a.size)
				// One bit per five-minute period per provider, even across restarts.
				if _, ok := d.Ads[name]; ok {
					if d.AdWindows == nil {
						d.AdWindows = make(map[string][5]uint64)
					}
					windows := d.AdWindows[name]
					i := (a.at - stamp) / 300
					windows[i/64] |= 1 << (i % 64)
					d.AdWindows[name] = windows
				}
			}
			if app != "" && len(d.Domains) < 32 && len(a.domain) <= 253 && len(app) <= 96 {
				d.Domains[a.domain] = app
			}
		}
		addMetric(d, d.Countries, a.country, a.size)
		if a.port > 0 {
			if previousProto != a.proto || previousPort != a.port {
				previousProto, previousPort = a.proto, a.port
				portLabel = a.proto + " " + strconv.Itoa(int(a.port))
			}
			addMetric(d, d.Ports, portLabel, a.size)
		}
		if a.proto == "UDP" && a.app == "WireGuard" {
			k := fmt.Sprintf("%s · %d", a.peer, a.port)
			v := d.VPN[k]
			if v == nil && len(d.VPN) < 12 {
				v = &model.VPNActivity{First: a.at}
				d.VPN[k] = v
			}
			if v != nil {
				if v.Last == 0 || a.at-v.Last > 120 {
					v.Windows++
				}
				v.First = min(v.First, a.at)
				v.Last = max(v.Last, a.at)
				if a.upload {
					plus(&v.Up, a.size)
				} else {
					plus(&v.Down, a.size)
				}
			}
		}
		if day != b.today || !a.upload || a.mac == "" || day.Partial {
			continue
		}
		prior := b.previous
		if prior == nil || prior.Day != stamp-86400 || prior.Partial || prior.Last-prior.First < 20*3600 {
			continue
		}
		prev := prior.Devices[id]
		if prev == nil || prev.Limited || d.Limited {
			continue
		}
		if activeHours(prev) < 12 {
			continue
		}
		emit := func(rule int, text string) {
			mark := id + strconv.Itoa(rule)
			if b.emitted[mark] {
				return
			}
			if b.emitted == nil {
				b.emitted = map[string]bool{}
			}
			k := key(id, stamp, rule)
			if _, ok := b.pending[k]; !ok && len(b.pending) < 128 {
				b.emitted[mark] = true
				b.pending[k] = notice{rule, text, a.scope, a.ip, a.peer, a.at}
			}
		}
		if a.proto == "TCP" && a.port == 22 && prev.Ports["TCP 22"] == 0 && d.Ports["TCP 22"] >= 4096 {
			emit(9900041, "New outbound TCP 22 · possible SSH · absent yesterday")
		}
		if len(a.country) == 2 && prev.Countries[a.country] == 0 && d.Countries[a.country] >= 1000000 {
			emit(9900042, "New country since yesterday · "+a.country+" · at least 1 MB")
		}
		if a.size < 2048 && a.at > 0 {
			k := [2]string{id, a.peer}
			v, ok := b.cadence[k]
			if !ok && len(b.cadence) >= 512 {
				continue
			}
			delta := a.at - v.last
			if delta >= 10 {
				if delta >= 30 && delta <= 600 && delta >= v.period-2 && delta <= v.period+2 {
					v.count++
				} else {
					v.count = 1
					v.period = delta
				}
				v.last = a.at
				b.cadence[k] = v
				if v.count == 30 {
					emit(9900043, fmt.Sprintf("Regular small uploads · every %d seconds · may be a keepalive", delta))
				}
			}
		}
	}
}

// Copy only the bounded counters while holding the ingestion lock. Do all
// JSON work and compression after releasing it.
func copyDaily(d *model.Daily) *model.Daily {
	c := *d
	c.Devices = make(map[string]*model.DailyDevice, len(d.Devices))
	for id, v := range d.Devices {
		item := *v
		item.Apps = maps.Clone(v.Apps)
		item.ProviderHistory = append([]int(nil), v.ProviderHistory...)
		item.Evidence = maps.Clone(v.Evidence)
		item.Hints = maps.Clone(v.Hints)
		item.Ads = maps.Clone(v.Ads)
		item.AdWindows = maps.Clone(v.AdWindows)
		item.Ports = maps.Clone(v.Ports)
		item.Countries = maps.Clone(v.Countries)
		item.Domains = maps.Clone(v.Domains)
		item.Associations = map[string]*model.Association{}
		for peer, a := range v.Associations {
			if a != nil {
				q := *a
				item.Associations[peer] = &q
			}
		}
		item.VPN = map[string]*model.VPNActivity{}
		for peer, a := range v.VPN {
			if a != nil {
				q := *a
				item.VPN[peer] = &q
			}
		}
		c.Devices[id] = &item
	}
	return &c
}
func compactDaily(d *model.Daily) []byte {
	for stage := 0; stage < 3; stage++ {
		raw, err := json.Marshal(d)
		if err != nil {
			return nil
		}
		if len(raw) < 2<<20 {
			var buf bytes.Buffer
			z, _ := zlib.NewWriterLevel(&buf, zlib.BestSpeed)
			z.Write(raw)
			z.Close()
			if buf.Len() <= 131072 {
				return buf.Bytes()
			}
		}
		d.Partial = true
		for _, v := range d.Devices {
			v.AdWindows = nil
			v.Associations = nil
			v.Hints = nil
			v.Evidence = nil
			v.Domains = map[string]string{}
			if stage == 1 {
				v.Apps = map[string]uint64{}
				v.Countries = map[string]uint64{}
				v.Ports = map[string]uint64{}
				v.VPN = map[string]*model.VPNActivity{}
			}
		}
	}
	return nil
}
func (st *Store) checkpointBook(ctx context.Context) {
	b := &st.book
	id := st.settings.ReceiverDataset
	if id == "" || !b.TryLock() {
		return
	}
	if !b.dirty && !b.previousDirty && len(b.pending) == 0 {
		b.Unlock()
		return
	}
	var snapshot *model.Daily
	var stamp int64
	day := b.today
	if b.previousDirty && b.previous != nil {
		day = b.previous
	}
	if day != nil {
		stamp = day.Day
		snapshot = copyDaily(day)
	}
	events := b.pending
	b.pending = map[string]notice{}
	if day == b.previous {
		b.previousDirty = false
	} else {
		b.dirty = false
	}
	b.Unlock()
	ok := false
	defer func() {
		if !ok {
			b.Lock()
			b.dirty = true
			if b.previous != nil && b.previous.Day == stamp {
				b.previousDirty = true
			}
			for k, v := range events {
				if len(b.pending) < 128 {
					b.pending[k] = v
				}
			}
			b.Unlock()
		}
	}()
	if snapshot == nil || st.checkBudget(false) != nil {
		return
	}
	compressed := compactDaily(snapshot)
	if len(compressed) == 0 {
		return
	}
	totals := addresses(snapshot)
	totals["ads"] = trackerVolume(snapshot)
	data, _ := json.Marshal(totals)
	tx, e := st.db.BeginTx(ctx, nil)
	if e != nil {
		return
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "INSERT OR REPLACE INTO device_day VALUES(?,?,?)", id, stamp, compressed); e != nil {
		return
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM device_day WHERE dataset=? AND day<?", id, stamp-int64(min(7, st.settings.History.Days))*86400); e != nil {
		return
	}
	if _, e = tx.ExecContext(ctx, "INSERT OR REPLACE INTO budget_day VALUES(?,?,?)", id, stamp, data); e != nil {
		return
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM budget_day WHERE dataset=? AND day<?", id, stamp-int64(min(31, st.settings.History.Days))*86400); e != nil {
		return
	}
	if rules := st.monitor.rules.Load(); rules != nil && len(rules.Budgets) > 0 {
		monthly, err := monthTotals(ctx, tx, id, stamp)
		if err != nil {
			return
		}
		for _, limit := range rules.Budgets {
			period, start, counts := "Daily", stamp, totals
			if limit.Monthly {
				period, start, counts = "Monthly", monthStart(stamp), monthly
			}
			var used uint64
			for _, member := range limit.Members {
				plus(&used, counts[member])
			}
			if used >= limit.MB*1000000 {
				k := key("limit", limit, start)
				events[k] = notice{Rule: 9900044, Title: fmt.Sprintf("%s limit reached · %s · %d MB", period, limit.Name, limit.MB), Scope: "lan", At: snapshot.Last}
			}
		}
	}
	for k, v := range events {
		if _, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport) VALUES(?,?,?,?,?,?,?,1,?,3,'alert','observed',1,?,'')`, id, "packet/behavior/"+k, v.At*1e9, v.Scope, v.IP, v.Peer, v.Rule, v.Title, (v.At-300)*1e9); e != nil {
			return
		}
	}
	ok = tx.Commit() == nil
}

func (st *Store) Pulse(ctx context.Context, id string, now time.Time, history bool) (model.Pulse, error) {
	p := model.Pulse{Budget: st.budget, History: []model.DayTotal{}}
	if id == "" || id != st.settings.ReceiverDataset {
		return p, errors.New("live dataset required")
	}
	today := now.UTC().Truncate(24 * time.Hour).Unix()
	b := &st.book
	b.Lock()
	for _, d := range []*model.Daily{b.today, b.previous} {
		if d == nil {
			continue
		}
		if d.Day == today {
			p.Today = copyDaily(d)
		} else if d.Day == today-86400 {
			p.Yesterday = copyDaily(d)
		}
	}
	b.Unlock()
	var e error
	if history {
		rows, e := st.reader.QueryContext(ctx, "SELECT stamp,up,down FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<? ORDER BY stamp", id, today-30*86400, today+86400)
		if e != nil {
			return p, e
		}
		defer rows.Close()
		var totals group
		var current *model.DayTotal
		for rows.Next() {
			var stamp int64
			var up, down string
			if e = rows.Scan(&stamp, &up, &down); e != nil {
				return p, e
			}
			day := stamp / 86400 * 86400
			if current == nil || day != current.Day {
				p.History = append(p.History, model.DayTotal{Day: day})
				current = &p.History[len(p.History)-1]
				totals = group{}
			}
			var a, c big.Int
			if _, ok := a.SetString(up, 10); !ok {
				return p, errors.New("bad total")
			}
			if _, ok := c.SetString(down, 10); !ok {
				return p, errors.New("bad total")
			}
			totals.add("upload", &a)
			totals.add("download", &c)
			current.Minutes++
			current.Up = totals.up.String()
			current.Down = totals.down.String()
			if day == today {
				p.Minutes++
			} else if day == today-86400 {
				p.PreviousMinutes++
			}
		}
		if e = rows.Err(); e != nil {
			return p, e
		}
		if e = st.reader.QueryRowContext(ctx, "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size").Scan(&p.Used); e != nil {
			return p, e
		}
		if e = st.reader.QueryRowContext(ctx, "SELECT count(*),coalesce(sum(length(body)),0) FROM protocol_cache WHERE dataset=?", id).Scan(&p.Buckets, &p.Cache); e != nil {
			return p, e
		}
	}
	for _, day := range []*model.Daily{p.Today, p.Yesterday} {
		if day == nil {
			continue
		}
		for _, d := range day.Devices {
			if len(d.AdWindows) == 0 {
				continue
			}
			d.AdPeriods = make(map[string]int, len(d.AdWindows))
			for name, windows := range d.AdWindows {
				for _, word := range windows {
					d.AdPeriods[name] += bits.OnesCount64(word)
				}
			}
			d.AdWindows = nil
		}
	}
	p.TrackerDays = map[int64]uint64{}
	days, e := st.reader.QueryContext(ctx, "SELECT day,body FROM budget_day WHERE dataset=? AND day>=? AND day<? AND length(body)<16384 LIMIT 7", id, today-6*86400, today)
	if e != nil {
		return p, e
	}
	defer days.Close()
	for days.Next() {
		var stamp int64
		var raw []byte
		var counts map[string]uint64
		if e = days.Scan(&stamp, &raw); e != nil {
			return p, e
		}
		if json.Unmarshal(raw, &counts) == nil {
			if n, ok := counts["ads"]; ok {
				p.TrackerDays[stamp] = n
			}
		}
	}
	if e = days.Err(); e != nil {
		return p, e
	}
	if p.Today != nil {
		p.TrackerDays[today] = trackerVolume(p.Today)
	}
	if p.Yesterday != nil {
		p.TrackerDays[today-86400] = trackerVolume(p.Yesterday)
	}
	p.Month, e = monthTotals(ctx, st.reader, id, today-86400)
	if e != nil {
		return p, e
	}
	if monthStart(today) != monthStart(today-86400) {
		p.Month = map[string]uint64{}
	}
	if p.Today != nil {
		for k, v := range addresses(p.Today) {
			p.Month[k] += v
		}
	}
	var usage unix.Rusage
	if history {
		const marker = "/var/run/wirehound-upgrade/state"
		if info, err := os.Lstat(marker); err == nil && info.Mode().IsRegular() && info.Size() <= 16 {
			if raw, err := os.ReadFile(marker); err == nil {
				switch v := strings.TrimSpace(string(raw)); v {
				case "testing", "confirmed", "restored", "inspect":
					p.Upgrade = v
				}
			}
		}
	}
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		p.CPUSeconds = float64(usage.Utime.Nano()+usage.Stime.Nano()) / 1e9
		p.Process = os.Getpid()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	p.Memory = int64(m.HeapAlloc)
	return p, nil
}

func trackerVolume(day *model.Daily) uint64 {
	var n uint64
	for _, d := range day.Devices {
		for _, value := range d.Ads {
			plus(&n, value)
		}
	}
	return n
}
func addresses(day *model.Daily) map[string]uint64 {
	out := map[string]uint64{}
	for _, v := range day.Devices {
		n := out[v.AddressKey]
		if plus(&n, v.Up) && plus(&n, v.Down) {
			out[v.AddressKey] = n
		}
	}
	return out
}
func monthStart(stamp int64) int64 {
	t := time.Unix(stamp, 0).UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC).Unix()
}
func monthTotals(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string, stamp int64) (map[string]uint64, error) {
	rows, e := db.QueryContext(ctx, "SELECT body FROM budget_day WHERE dataset=? AND day>=? AND day<=? AND length(body)<16384 LIMIT 31", id, monthStart(stamp), stamp)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	totals := map[string]uint64{}
	for rows.Next() {
		var raw []byte
		var values map[string]uint64
		if e = rows.Scan(&raw); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(raw, &values); e != nil {
			return nil, e
		}
		for k, v := range values {
			if k == "ads" {
				continue
			}
			n := totals[k]
			if !plus(&n, v) {
				return nil, errors.New("budget total overflow")
			}
			totals[k] = n
		}
	}
	return totals, rows.Err()
}

func activeHours(d *model.DailyDevice) int {
	n := 0
	for _, v := range d.Hours {
		if v > 0 {
			n++
		}
	}
	return n
}

// MonitorProbe reads only the latest stored counters. No per-packet work or network probes.
func (st *Store) MonitorProbe(ctx context.Context, id string) (model.MonitorProbe, error) {
	var p model.MonitorProbe
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		p.Process = os.Getpid()
		p.CPUSeconds = float64(usage.Utime.Nano()+usage.Stime.Nano()) / 1e9
	}
	var raw string
	start := time.Now()
	err := st.reader.QueryRowContext(ctx, "SELECT stats FROM feed WHERE dataset=? AND length(stats)<=65536", id).Scan(&raw)
	p.ReadMS = float64(time.Since(start)) / 1e6
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	var s source.FeedStats
	if err = json.Unmarshal([]byte(raw), &s); err != nil {
		return p, err
	}
	p.Available = true
	p.Frames, p.CaptureMissed, p.QueueMissed = s.Datagrams, s.KernelDrops, s.QueueDrops
	return p, nil
}
