package store

import (
	"cmp"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

const (
	providerInterval   = 300 // fixed UTC seconds
	maxProviderKeys    = 1024
	maxProviderHistory = 1024 // device windows, no peer addresses
	maxProviderBytes   = 1<<53 - 1
)

// Only the monitor's committed deltas visit this index. A positive match
// requires one device (scope, local address and hardware), VLAN and endpoint.
// An incompatible name on *any* device vetoes that address for this window.
type providerKey struct {
	device, peer string
	tag, port    uint16
	udp          bool
}

type providerLane struct {
	up, down uint64
	minutes  uint8
}

type providerWindow struct {
	index               int64
	providers           map[string]string // an existing empty value is a permanent veto
	lanes               map[providerKey]*providerLane
	incomplete, limited bool
}

type providerPeriod struct {
	index             int64
	device, scope, ip string
	sample            model.ProviderEstimates
}

type providerBook struct {
	dataset             string
	latest, resumeAfter int64
	open                [2]*providerWindow
	recent              []providerPeriod
}

func webPort(a activityDelta) bool {
	return a.proto == "TCP" && (a.port == 80 || a.port == 443 || a.port == 8080 || a.port == 8443) ||
		a.proto == "UDP" && a.port == 443
}

func (w *providerWindow) observe(id string, a activityDelta) {
	web, named := webPort(a), a.domain != ""
	blocked := a.ambiguous || wireGuardActivity(a) || strings.Contains(a.reason, "App override")
	if w.incomplete || a.peer == "" || !web && !named && !blocked {
		return
	}
	previous, known := w.providers[a.peer]
	if !known {
		if len(w.providers) == maxProviderKeys {
			w.limited = true
			return // never evict conflicts to admit another address
		}
		addr, err := netip.ParseAddr(a.peer)
		if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
			return
		}
	}
	// An unrelated hostname on a nonstandard port also signals sharing.
	if named || blocked {
		provider := policy.WebProvider(a.domain)
		if blocked || provider == "" || known && previous != provider {
			w.providers[a.peer] = ""
			return
		}
		w.providers[a.peer] = provider
	}
	if !web || a.mac == "" || a.ip == "" || a.scope == "" {
		return
	}
	if named {
		// DNS and recorded evidence may contradict a direct observation,
		// but cannot support a new association, even when often repeated.
		method := nameMethod(a.reason)
		if a.proto == "TCP" && method != "HTTP Host" && method != "TLS SNI" ||
			a.proto == "UDP" && method != "QUIC SNI" {
			return
		}
	} else if a.classified || identified(a.app) || strings.Contains(a.reason, "nDPI") {
		return
	}
	k := providerKey{id, a.peer, a.tag, a.port, a.proto == "UDP"}
	lane := w.lanes[k]
	if lane == nil {
		if len(w.lanes) == maxProviderKeys {
			w.limited = true
			return
		}
		lane = &providerLane{}
		w.lanes[k] = lane
	}
	switch {
	case named:
		// A name can persist on both directions of a socket. Count minutes
		// of named activity, never packets, requests or handshakes.
		lane.minutes |= 1 << ((a.at / 60) % 5)
	case a.upload:
		w.incomplete = !plus(&lane.up, a.size)
	default:
		w.incomplete = !plus(&lane.down, a.size)
	}
}

// Compute the projection at read/close time. A later conflicting name must
// remove an earlier tentative estimate, regardless of input order.
func (w *providerWindow) samples() map[string]*model.ProviderEstimates {
	out := map[string]*model.ProviderEstimates{}
	for k, lane := range w.lanes {
		if lane.up == 0 && lane.down == 0 {
			continue
		}
		p := out[k.device]
		if p == nil {
			p = &model.ProviderEstimates{Limited: w.limited || w.incomplete, Rows: []model.ProviderEstimate{}}
			out[k.device] = p
		}
		if !plus(&p.Unnamed, lane.up) || !plus(&p.Unnamed, lane.down) || p.Unnamed > maxProviderBytes {
			return nil
		}
		name := w.providers[k.peer]
		if name == "" || lane.minutes == 0 || w.incomplete {
			continue
		}
		level := "low"
		if bits.OnesCount8(lane.minutes) >= 2 {
			level = "moderate"
		}
		addProvider(p, model.ProviderEstimate{Provider: name, Confidence: level, Upload: lane.up, Download: lane.down})
	}
	for _, p := range out {
		rankProviders(p)
	}
	return out
}

func addProvider(p *model.ProviderEstimates, r model.ProviderEstimate) {
	for i := range p.Rows {
		old := &p.Rows[i]
		if old.Provider == r.Provider && old.Confidence == r.Confidence {
			old.Upload += r.Upload // bounded by the combined unnamed sample
			old.Download += r.Download
			return
		}
	}
	p.Rows = append(p.Rows, r)
}

func rankProviders(p *model.ProviderEstimates) {
	slices.SortFunc(p.Rows, func(a, b model.ProviderEstimate) int {
		return cmp.Or(cmp.Compare(b.Upload+b.Download, a.Upload+a.Download),
			cmp.Compare(a.Provider, b.Provider), cmp.Compare(b.Confidence, a.Confidence))
	})
	if len(p.Rows) > model.MaxProviderRows {
		p.Limited = true
		p.Rows = p.Rows[:model.MaxProviderRows]
	}
}

func mergeProviders(dst **model.ProviderEstimates, src model.ProviderEstimates) {
	if *dst == nil {
		*dst = &model.ProviderEstimates{Rows: []model.ProviderEstimate{}}
	}
	p := *dst
	if src.Unnamed > maxProviderBytes-p.Unnamed {
		p.Limited = true
		return
	}
	p.Unnamed += src.Unnamed
	p.Limited = p.Limited || src.Limited
	for _, r := range src.Rows {
		addProvider(p, r)
	}
	rankProviders(p)
}

func validProviderSample(d *model.DailyDevice) bool {
	p, s := d.ProbableProviders, d.SiteTraffic
	if p == nil || s == nil || d.Identity == "" || p.Unnamed == 0 || p.Unnamed > maxProviderBytes ||
		s.Named == 0 && len(p.Rows) != 0 ||
		p.Unnamed > s.Bytes-s.WireGuard-s.Named || len(p.Rows) > model.MaxProviderRows || p.Rows == nil {
		return false
	}
	var up, down uint64
	for i, r := range p.Rows {
		if !policy.KnownWebProvider(r.Provider) || r.Confidence != "low" && r.Confidence != "moderate" ||
			r.Upload == 0 && r.Download == 0 || !plus(&up, r.Upload) || !plus(&down, r.Download) {
			return false
		}
		for _, old := range p.Rows[:i] {
			if old.Provider == r.Provider && old.Confidence == r.Confidence {
				return false
			}
		}
	}
	unnamedUp := s.Upload - s.UploadNamed
	return up <= p.Unnamed && down <= p.Unnamed-up && up <= unnamedUp && down <= s.Bytes-s.WireGuard-s.Named-unnamedUp
}

// Keep one window of grace for batches crossing a boundary. Only aggregate
// counters survive that grace period. All calls hold the daily book lock.
func (b *dailyBook) providerWindow(dataset string, at int64) *providerWindow {
	p := &b.providers
	if p.dataset != "" && p.dataset != dataset {
		*p = providerBook{}
	}
	p.dataset = dataset
	index := at / providerInterval
	if index <= p.resumeAfter || index < p.latest-1 {
		// A clock reversal into sealed data has no trustworthy conflict
		// list. Withhold affected estimates, never touch the traffic ledger.
		if index != p.resumeAfter {
			if day := b.providerDay(index); day != nil {
				for _, d := range day.Devices {
					if q := d.ProbableProviders; q != nil {
						q.Rows, q.Limited = []model.ProviderEstimate{}, true
					}
				}
				p.recent = nil
			}
		}
		return nil
	}
	if index > p.latest {
		for i, w := range p.open {
			if w != nil && w.index < index-1 {
				b.closeProviders(w)
				p.open[i] = nil
			}
		}
		p.latest = index
	}
	slot := &p.open[index%2]
	if *slot == nil {
		*slot = &providerWindow{index: index, providers: map[string]string{}, lanes: map[providerKey]*providerLane{}}
	}
	return *slot
}

func (b *dailyBook) providerDay(index int64) *model.Daily {
	for _, day := range []*model.Daily{b.today, b.previous} {
		if day != nil && day.Day == index*providerInterval/86400*86400 {
			return day
		}
	}
	return nil
}

func (b *dailyBook) closeProviders(w *providerWindow) {
	day := b.providerDay(w.index)
	if day == nil {
		return
	}
	if day == b.previous {
		b.previousDirty = true
	} else {
		b.dirty = true
	}
	p := &b.providers
	for id, q := range w.samples() {
		d := day.Devices[id]
		if d == nil {
			continue
		}
		mergeProviders(&d.ProbableProviders, *q)
		p.recent = append(p.recent, providerPeriod{w.index, id, d.Scope, d.IP, *q})
	}
	if len(p.recent) > maxProviderHistory {
		p.recent = slices.Clone(p.recent[len(p.recent)-maxProviderHistory:])
	}
}

func (b *dailyBook) providerSnapshot(day *model.Daily, live bool) *model.Daily {
	out := copyDaily(day)
	for _, w := range b.providers.open {
		if w == nil || day != b.providerDay(w.index) {
			continue
		}
		for id, q := range w.samples() {
			if d := out.Devices[id]; d != nil {
				// Do not persist tentative associations for an open interval
				// whose conflicts cannot be reconstructed after restart.
				if !live && w.index == b.providers.latest {
					q.Rows, q.Limited = nil, true
				}
				mergeProviders(&d.ProbableProviders, *q)
			}
		}
	}
	for _, d := range out.Devices {
		if !validProviderSample(d) {
			d.ProbableProviders = nil
		} else if s := d.SiteTraffic; s.Bytes < d.Up+d.Down ||
			s.TCP443-s.TCP443Named+s.UDP443-s.UDP443Named > d.ProbableProviders.Unnamed {
			d.ProbableProviders.Limited = true
		}
	}
	return out
}

// Summarised traffic lacks the hardware and evidence needed to redo the
// join safely. Reuse only direct-monitor samples wholly inside this device
// selection. Never transfer an unfiltered estimate into a filtered report.
func (b *dailyBook) inspectorProviders(s *inspectorScan) *model.ProviderEstimates {
	r := &s.result
	if s.focus == "" || s.peer != "" || s.Filter != (model.Filter{Dataset: s.Dataset}) ||
		r.Pending || r.Usage == nil || r.MissingDetail || r.Limited || r.Usage.Partial || !b.TryLock() {
		return nil
	}
	defer b.Unlock()
	p := &b.providers
	if p.dataset != s.Dataset {
		return nil
	}
	var out *model.ProviderEstimates
	var device string
	// Identity timestamps have second resolution, unlike the scan.
	endSecond := r.End.Unix()
	if r.End.Nanosecond() != 0 {
		endSecond++
	}
	// The Inspector identifies a host by address, not by hardware. Include
	// named-only and non-web users of that address in the identity check.
	for _, day := range []*model.Daily{b.today, b.previous} {
		if day == nil || day.Day+86400 <= r.Start.Unix() || day.Day >= endSecond {
			continue
		}
		if day.Partial {
			return nil // the device limit may have concealed another occupant
		}
		for id, d := range day.Devices {
			if d.Scope != s.zone || d.IP != s.focus || d.Last < r.Start.Unix() || d.First >= endSecond {
				continue
			}
			if d.Identity == "" || device != "" && device != id {
				return nil
			}
			device = id
		}
	}
	if device == "" {
		return nil
	}
	add := func(index int64, id, scope, ip string, q model.ProviderEstimates) bool {
		if scope != s.zone || ip != s.focus || b.providerDay(index) == nil || index*providerInterval*1e9 < r.Start.UnixNano() ||
			(index+1)*providerInterval > r.End.Unix() {
			return true
		}
		if device != id {
			return false
		}
		mergeProviders(&out, q)
		return true
	}
	for _, v := range p.recent {
		if !add(v.index, v.device, v.scope, v.ip, v.sample) {
			return nil
		}
	}
	for _, w := range p.open {
		if w == nil || (w.index+1)*providerInterval > r.End.Unix() {
			continue
		}
		day := b.providerDay(w.index)
		if day != nil {
			for id, q := range w.samples() {
				if d := day.Devices[id]; d != nil && !add(w.index, id, d.Scope, d.IP, *q) {
					return nil
				}
			}
		}
	}
	if out == nil {
		return nil
	}
	// The Inspector may have used a shorter retention tier. Bound the
	// sample by the actual unnamed non-tunnel bytes it could account for.
	parse := func(raw string) uint64 {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return ^uint64(0)
		}
		return n
	}
	total, named, tunnel, outer := parse(r.Usage.Total), parse(r.HostnameBytes), parse(r.WireGuardBytes), parse(r.WireGuardNamed)
	if total > maxProviderBytes || named > total || outer > named || outer > tunnel ||
		named == outer && len(out.Rows) > 0 ||
		tunnel-outer > total-named || out.Unnamed > total-named-(tunnel-outer) {
		return nil
	}
	up, down := parse(r.Usage.Upload), parse(r.Usage.Download)
	if up > total || down != total-up {
		return nil
	}
	for _, row := range out.Rows {
		if row.Upload > up || row.Download > down {
			return nil
		}
		up -= row.Upload
		down -= row.Download
	}
	out.Limited = out.Limited || out.Unnamed < total-named-(tunnel-outer)
	return out
}
