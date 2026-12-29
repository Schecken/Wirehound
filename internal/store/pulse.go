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
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

const pulseSchema = `CREATE TABLE IF NOT EXISTS budget_day(dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE,day INTEGER, body BLOB, PRIMARY KEY(dataset,day)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_day(dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE, day INTEGER, body BLOB NOT NULL, PRIMARY KEY(dataset,day)) WITHOUT ROWID;`

type activityDelta struct {
	monitored, ambiguous, classified                                bool
	tag                                                             uint16
	wireGuardRole                                                   string
	at                                                              int64
	scope, ip, peer, name, mac, app, domain, country, proto, reason string
	port                                                            uint16
	upload                                                          bool
	netFlow                                                         bool
	fields                                                          passive.AdFields
	size                                                            uint64
}

type dailyBook struct {
	providers providerBook
	retention int
	sync.Mutex
	save            sync.Mutex
	today, previous *model.Daily
	unreadable      [2]int64
	dirty           bool
	previousDirty   bool
	recentRoles     map[tunnelSocket]roleTimes
	pending         map[string]notice
	sshSent         map[[2]string]uint64
	sshEmitted      map[string]bool
}
type notice struct {
	Rule                   int
	Title, Scope, IP, Peer string
	At                     int64
}

func daily(stamp int64) *model.Daily {
	return &model.Daily{Day: stamp, Devices: map[string]*model.DailyDevice{}}
}
func readDay(ctx context.Context, db *sql.DB, id string, stamp int64) *model.Daily {
	day, _ := loadDay(ctx, db, id, stamp)
	return day
}

func loadDay(ctx context.Context, db *sql.DB, id string, stamp int64) (*model.Daily, error) {
	var raw []byte
	err := db.QueryRowContext(ctx, "SELECT body FROM device_day WHERE dataset=? AND day=? AND length(body)<=131072", id, stamp).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeDay(raw, stamp), nil
}

func decodeDay(raw []byte, stamp int64) *model.Daily {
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
		if !validBreakdown(v) {
			v.Breakdown = nil
		}
		if !validNameCoverage(v) {
			v.NameCoverage = nil
		}
		if !validVisibility(v) {
			v.Visibility = nil
		}
		if !validSiteTraffic(v) {
			v.SiteTraffic = nil
		}
		if !validProviderSample(v) {
			v.ProbableProviders = nil
		}
		v.WireGuardRole = tunnelRole(v.WireGuardRole)
		for _, peer := range v.VPN {
			if peer != nil {
				peer.Role = tunnelRole(peer.Role)
			}
		}
		for name, sent := range v.AdUploads {
			if total, ok := v.Ads[name]; !ok || sent > total {
				delete(v.AdUploads, name)
			}
		}
		if !validAdDestinations(v, stamp) {
			v.AdDestinations = nil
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
		if d := st.book.today; d != nil && st.settings.MonitorInterface != "" {
			// No address evidence survives a restart. Do not resume a
			// partially observed window with a blank conflict list.
			st.book.providers.resumeAfter = d.Last / providerInterval
		}
		if st.settings.MonitorInterface == "" {
			// A late export can start a missing day, but must never replace
			// a saved report we could not decode.
			if st.book.previous == nil {
				var exists bool
				err := st.reader.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM device_day WHERE dataset=? AND day=?)", id, stamp-86400).Scan(&exists)
				if err != nil || exists {
					st.book.unreadable[1] = stamp - 86400
				}
			}
			if st.book.today == nil {
				st.book.unreadable[0] = stamp
				st.book.today, st.book.previous = st.book.previous, nil
			}
		}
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

// Only a complete partition can explain the coverage figure. A day that
// predates these counters must stay without detail even after a later write.
func validNameCoverage(d *model.DailyDevice) bool {
	c := d.NameCoverage
	if c == nil {
		return false
	}
	named, total, missing := c.Observed, d.Up, c.TCP443
	return plus(&named, c.DNS) && plus(&named, c.Recorded) && named == d.Resolved &&
		plus(&total, d.Down) && plus(&missing, c.UDP443) && plus(&missing, c.OtherTCP) &&
		plus(&missing, c.OtherUDP) && plus(&missing, c.OtherIP) && plus(&named, missing) && named == total
}

func recordNameCoverage(d *model.DailyDevice, a activityDelta) {
	c := d.NameCoverage
	if c == nil {
		return
	}
	var counter *uint64
	switch {
	case a.domain != "":
		// A local service override or nDPI changes the application label,
		// not the source of its name. EVE can replace a prior DNS hint.
		switch nameMethod(a.reason) {
		case "TLS SNI", "QUIC SNI", "HTTP Host":
			counter = &c.Observed
		case "DNS", "Pi-hole DNS":
			counter = &c.DNS
		default:
			counter = &c.Recorded
		}
	case a.proto == "TCP" && a.port == 443:
		counter = &c.TCP443
	case a.proto == "UDP" && a.port == 443:
		counter = &c.UDP443
	case a.proto == "TCP":
		counter = &c.OtherTCP
	case a.proto == "UDP":
		counter = &c.OtherUDP
	default:
		counter = &c.OtherIP
	}
	if !plus(counter, a.size) {
		d.NameCoverage = nil
		d.Limited = true
	}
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

// A custom provider name may itself contain the separator.
func adProvider(name string) string {
	if i := strings.LastIndex(name, " · "); i >= 0 {
		return name[:i]
	}
	return name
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
	if !prior.Partial && !prev.Limited && prior.Last-prior.First >= 72000 && activeHours(prev) >= 12 && siteNamed(prev) > 0 {
		names := make(map[string]struct{}, len(prev.Ads))
		for name := range prev.Ads {
			names[adProvider(name)] = struct{}{}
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
	}
	var last [3]string
	var previousProto, portLabel string
	var previousDomain, hostname string
	var previousPort uint16
	var id string
	for _, a := range events {
		if a.at <= 0 || a.at > 9223372036 || a.size == 0 {
			continue
		}
		stamp := a.at / 86400 * 86400
		var window *providerWindow
		if a.monitored && !a.netFlow {
			window = b.providerWindow(dataset, a.at)
			if partial && window != nil {
				window.incomplete = true
			}
		}
		if a.netFlow && (stamp == b.unreadable[0] || stamp == b.unreadable[1]) {
			continue
		}
		if b.today == nil || stamp > b.today.Day {
			b.previous = b.today
			b.previousDirty = b.dirty
			b.today = daily(stamp)
			b.sshSent = nil
			b.sshEmitted = nil
		}
		day := b.today
		if partial {
			day.Partial = true
		}
		if day.Day != stamp {
			// A receiver may see today's first flow before yesterday's last.
			// Keep any older unsaved summary until it has been checkpointed.
			if a.netFlow && day.Day-stamp == 86400 && (b.previous == nil || b.previous.Day < stamp && !b.previousDirty) {
				b.previous = daily(stamp)
			}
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
				if window != nil {
					window.incomplete = true
				}
				continue
			}
			d = &model.DailyDevice{Scope: a.scope, IP: a.ip, First: a.at, Apps: map[string]uint64{}, Ads: map[string]uint64{}, Countries: map[string]uint64{}, Ports: map[string]uint64{}, Domains: map[string]string{}, VPN: map[string]*model.VPNActivity{}}
			d.Breakdown = &model.HourlyBreakdown{}
			d.NameCoverage = &model.NameCoverage{}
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
			d.Breakdown = nil
			d.NameCoverage = nil
			d.Visibility = nil
			d.SiteTraffic = nil
			d.ProbableProviders = nil
			if window != nil {
				window.incomplete = true
			}
			d.Limited = true
			continue
		}
		// Match the same usable hostnames as the ad sample. Consecutive
		// transfers often share a label, so validate it once per run.
		if a.domain != previousDomain {
			previousDomain, hostname = a.domain, watchDomain(a.domain)
		}
		if a.domain != "" && a.domain != "Unknown" && hostname == "" {
			a.ambiguous = true
		}
		a.domain = hostname
		app := family(a.app, a.domain)
		recordBreakdown(d, (a.at-stamp)/3600, app, a)
		// Historical hints are separate from named traffic and can never trigger rules.
		if d.Evidence == nil {
			d.Evidence = make(map[string]uint64)
		}
		method, confidence := identification(a.reason, a.app, a.domain)
		recordNameCoverage(d, a)
		recordVisibility(d, a)
		if window != nil {
			window.observe(id, a)
		}
		evidence := "Transport only"
		if app != "" || a.domain != "" {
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
		if a.domain != "" {
			if a.peer != "" {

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
			if !plus(&d.Resolved, a.size) {
				d.NameCoverage = nil
				d.Visibility = nil
				d.SiteTraffic = nil
				d.Limited = true
			}
			// A named VPN peer is not a destination visited through it.
			if ad, ok := ads.Lookup(a.domain); ok && !wireGuardActivity(a) {
				name := ad.Provider + " · " + ad.Category
				before, seen := d.Ads[name]
				addMetric(d, d.Ads, name, a.size)
				if d.Ads[name] > before {
					recordAdDetail(d, name, seen, a, stamp)
					recordAdDestination(d, ad, a)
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
		if wireGuardActivity(a) {
			b.observeTunnel(dataset, a)
			d.WireGuardRole = combineRoles(d.WireGuardRole, a.wireGuardRole)
			k := fmt.Sprintf("%s · %d", a.peer, a.port)
			v := d.VPN[k]
			if v == nil && len(d.VPN) < 12 {
				v = &model.VPNActivity{First: a.at}
				d.VPN[k] = v
			}
			if v != nil {
				v.Role = combineRoles(v.Role, a.wireGuardRole)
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
		// Country changes and regular intervals alone are common background
		// activity. Keep the traffic in reports without issuing an alert.
		if day != b.today || !a.upload || a.proto != "TCP" || a.port != 22 || a.mac == "" || day.Partial || b.sshEmitted[id] {
			continue
		}
		prior := b.previous
		if prior == nil || prior.Day != stamp-86400 || prior.Partial || prior.Last-prior.First < 20*3600 {
			continue
		}
		prev := prior.Devices[id]
		if prev == nil || prev.Limited || d.Limited || prev.Ports["TCP 22"] != 0 || activeHours(prev) < 12 {
			continue
		}
		addr, err := netip.ParseAddr(a.peer)
		if err != nil || addr.Zone() != "" || !source.PublicUploadPeer(addr) {
			continue
		}
		// Device.Ports includes downloads and other peers. Count only the
		// observed outbound bytes for this address since startup or UTC midnight.
		pair := [2]string{id, a.peer}
		if b.sshSent == nil {
			b.sshSent = make(map[[2]string]uint64)
			b.sshEmitted = make(map[string]bool)
		}
		if _, ok := b.sshSent[pair]; !ok && len(b.sshSent) >= 512 {
			continue
		}
		b.sshSent[pair] += a.size
		if b.sshSent[pair] < 4096 {
			continue
		}
		const rule = 9900041
		k := key(id, stamp, rule)
		if _, ok := b.pending[k]; !ok && len(b.pending) < 128 {
			b.sshEmitted[id] = true
			b.pending[k] = notice{rule, "Possible SSH connection to " + a.peer + " · 4 KB or more sent", a.scope, a.ip, a.peer, a.at}
		}
	}
}

// Only record detail for a retained provider/category. If a legacy or
// compacted day already had bytes without detail, its split and timing
// cannot be reconstructed by observing another transfer later that day.
func recordAdDetail(d *model.DailyDevice, name string, seen bool, a activityDelta, stamp int64) {
	if sent, known := d.AdUploads[name]; known || !seen {
		if d.AdUploads == nil {
			d.AdUploads = make(map[string]uint64)
		}
		if a.upload {
			sent += a.size // bounded by the successful total update
		}
		d.AdUploads[name] = sent
	}
	if windows, known := d.AdWindows[name]; known || !seen {
		if d.AdWindows == nil {
			d.AdWindows = make(map[string][5]uint64)
		}
		i := (a.at - stamp) / 300
		windows[i/64] |= 1 << (i % 64)
		d.AdWindows[name] = windows
	}
}

// Copy only the bounded counters while holding the ingestion lock. Do all
// JSON work and compression after releasing it.
func copyDaily(d *model.Daily) *model.Daily {
	c := *d
	c.Devices = make(map[string]*model.DailyDevice, len(d.Devices))
	for id, v := range d.Devices {
		item := *v
		if v.Breakdown != nil {
			detail := *v.Breakdown
			item.Breakdown = &detail
		}
		if v.ProbableProviders != nil {
			sample := *v.ProbableProviders
			sample.Rows = append([]model.ProviderEstimate{}, sample.Rows...)
			item.ProbableProviders = &sample
		}
		if v.SiteTraffic != nil {
			sample := *v.SiteTraffic
			item.SiteTraffic = &sample
		}
		if v.Visibility != nil {
			sample := *v.Visibility
			item.Visibility = &sample
		}
		if v.NameCoverage != nil {
			detail := *v.NameCoverage
			item.NameCoverage = &detail
		}
		item.Apps = maps.Clone(v.Apps)
		item.ProviderHistory = append([]int(nil), v.ProviderHistory...)
		item.Evidence = maps.Clone(v.Evidence)
		item.Hints = maps.Clone(v.Hints)
		item.Ads = maps.Clone(v.Ads)
		item.AdUploads = maps.Clone(v.AdUploads)
		item.AdWindows = maps.Clone(v.AdWindows)
		item.AdDestinations = append([]model.AdDestination(nil), v.AdDestinations...)
		for i := range item.AdDestinations {
			item.AdDestinations[i].Fields = append([]string(nil), v.AdDestinations[i].Fields...)
		}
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
	for stage := -5; stage < 3; stage++ {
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
		// Preserve existing day totals and visibility ahead of new detail.
		if stage == -5 {
			for _, v := range d.Devices {
				v.Breakdown = nil
			}
			continue
		}
		if stage == -4 {
			for _, v := range d.Devices {
				v.ProbableProviders = nil
			}
			continue
		}
		if stage == -3 {
			for _, v := range d.Devices {
				v.SiteTraffic = nil
			}
			continue
		}
		if stage == -2 {
			for _, v := range d.Devices {
				v.Visibility = nil
			}
			continue
		}
		// Discard optional endpoint detail before sacrificing any of the
		// existing daily totals, timing or coverage under storage pressure.
		if stage == -1 {
			for _, v := range d.Devices {
				v.AdDestinations = nil
			}
			continue
		}
		d.Partial = true
		for _, v := range d.Devices {
			v.NameCoverage = nil
			v.AdWindows = nil
			v.AdUploads = nil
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

// Each NetFlow datagram has a single receipt time. At rollover a late
// export may have updated a day just before it falls out of the two slots.
// Save expiring days after the raw transaction, within one checkpoint budget.
func (st *Store) flushExpiredDays(ctx context.Context, received time.Time) {
	before := received.UTC().Truncate(24*time.Hour).Unix() - 86400
	b := &st.book
	b.Lock()
	previous := b.previousDirty && b.previous != nil && b.previous.Day < before
	today := b.dirty && b.today != nil && b.today.Day < before
	b.Unlock()
	if !previous && !today {
		return
	}
	save, stop := context.WithTimeout(ctx, 120*time.Millisecond)
	defer stop()
	st.checkpointBook(save)
	if previous && today {
		st.checkpointBook(save)
	}
}

func (st *Store) checkpointBook(ctx context.Context) {
	st.checkpointDay(ctx, false)
}

// Current and late exports can arrive in every batch. Give both days a
// turn within the same time budget, even when yesterday is always dirty.
func (st *Store) checkpointReceiver(ctx context.Context) {
	st.checkpointDay(ctx, true)
	if ctx.Err() == nil {
		st.checkpointDay(ctx, false)
	}
}

func (st *Store) checkpointDay(ctx context.Context, preferToday bool) {
	b := &st.book
	id := st.settings.ReceiverDataset
	if id == "" {
		return
	}
	if st.settings.MonitorInterface == "" {
		// A receiver can also checkpoint at rollover. Serialize through
		// commit so an older timer snapshot cannot replace a newer save.
		b.save.Lock()
		defer b.save.Unlock()
		if ctx.Err() != nil {
			return
		}
		b.Lock()
	} else if !b.TryLock() {
		return
	}
	if !b.dirty && !b.previousDirty && len(b.pending) == 0 {
		b.Unlock()
		return
	}
	var snapshot *model.Daily
	var stamp int64
	day := b.today
	if b.previousDirty && b.previous != nil && !(preferToday && b.dirty) {
		day = b.previous
	}
	if day != nil {
		stamp = day.Day
		snapshot = b.providerSnapshot(day, false)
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
	totals["ads"], totals["ads_named"] = trackerVolume(snapshot)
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
		revision := 1
		if v.Rule == 9900041 {
			revision = 2
		}
		if _, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport) VALUES(?,?,?,?,?,?,?,?,?,3,'alert','observed',1,?,'')`, id, "packet/behavior/"+k, v.At*1e9, v.Scope, v.IP, v.Peer, v.Rule, revision, v.Title, (v.At-300)*1e9); e != nil {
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
	if st.settings.MonitorInterface != "" {
		rules := st.monitor.rules.Load()
		enabled := rules != nil && rules.AdFields
		p.AdFieldCheck = &enabled
	}
	today := now.UTC().Truncate(24 * time.Hour).Unix()
	b := &st.book
	b.Lock()
	for _, d := range []*model.Daily{b.today, b.previous} {
		if d == nil {
			continue
		}
		if d.Day == today {
			p.Today = b.providerSnapshot(d, true)
		} else if d.Day == today-86400 {
			p.Yesterday = b.providerSnapshot(d, true)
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
			d.Breakdown = nil
			summarizeAdWindows(d)
			for i := range d.AdDestinations {
				v := &d.AdDestinations[i]
				v.Purpose = ""
				if !v.Custom {
					service := policy.AdService{Category: v.Category, Provider: v.Provider}
					v.Purpose = service.Purpose(v.Domain)
				}
			}
		}
	}
	p.TrackerDays = map[int64]uint64{}
	p.TrackerNamed = map[int64]uint64{}
	setDay := func(stamp int64, listed, named uint64) {
		// Older summaries saved a zero even when no names were visible.
		// Retain their positive observations, but never assume coverage.
		if listed > 0 || named > 0 {
			p.TrackerDays[stamp] = listed
		} else {
			delete(p.TrackerDays, stamp)
		}
		if named > 0 {
			p.TrackerNamed[stamp] = named
		} else {
			delete(p.TrackerNamed, stamp)
		}
	}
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
				setDay(stamp, n, counts["ads_named"])
			}
		}
	}
	if e = days.Err(); e != nil {
		return p, e
	}
	for _, day := range []*model.Daily{p.Today, p.Yesterday} {
		if day != nil {
			listed, named := trackerVolume(day)
			setDay(day.Day, listed, named)
		}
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

// On the response copy only, union all categories for the same provider on
// this device. Two labels in one window do not imply a second contact.
func summarizeAdWindows(d *model.DailyDevice) {
	d.AdPeriods, d.AdProviderPeriods = nil, nil
	if len(d.AdWindows) == 0 {
		d.AdWindows = nil
		return
	}
	d.AdPeriods = make(map[string]int, len(d.AdWindows))
	byProvider := map[string][5]uint64{}
	incomplete := map[string]bool{}
	for name := range d.Ads {
		windows := d.AdWindows[name]
		provider := adProvider(name)
		if windows == [5]uint64{} {
			incomplete[provider] = true
			continue
		}
		combined := byProvider[provider]
		for i, word := range windows {
			d.AdPeriods[name] += bits.OnesCount64(word)
			combined[i] |= word
		}
		byProvider[provider] = combined
	}
	d.AdProviderPeriods = make(map[string]int, len(byProvider))
	for provider, windows := range byProvider {
		if !incomplete[provider] {
			for _, word := range windows {
				d.AdProviderPeriods[provider] += bits.OnesCount64(word)
			}
		}
	}
	d.AdWindows = nil
}

func trackerVolume(day *model.Daily) (listed, named uint64) {
	legacy := false
	for _, d := range day.Devices {
		legacy = legacy || legacyPeerMatches(d)
		plus(&named, siteNamed(d))
		for _, value := range d.Ads {
			plus(&listed, value)
		}
	}
	if legacy {
		// Preserve saved positive observations without claiming a site base.
		named = 0
	}
	return listed, named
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
			if k == "ads" || k == "ads_named" {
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
