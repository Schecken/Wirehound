package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"
)

// The history worker owns this bounded 24-hour model. No per-packet work
// or new on-disk index. Missing minutes never count as quiet observations.
type address struct{ scope, ip string }
type patternKey struct {
	device address
	kind   int
	label  string
}
type deviceDay struct {
	active [288]bool
	kb     [288]uint32
	last   int64
}
type recentSize struct {
	up, down     uint64
	peer, domain string
	biggest      uint64
}
type observation struct {
	minutes int
	traffic map[patternKey]*recentSize
	limited bool
}
type behavior struct {
	cursor                  int64
	devices                 map[address]*deviceDay
	known                   map[patternKey]int64
	coverage                [288]int
	fullUntil, appFullUntil int64
	apps                    map[patternKey]int64
}
type behaviorAlert struct {
	rule        int
	title, peer string
	device      address
}

const (
	spike = 9900024 + iota
	destination
	returning
	newApp
)

func (o *observation) add(k patternKey, peer, domain string, u, d uint64) {
	t := o.traffic[k]
	if t == nil {
		if len(o.traffic) >= 1024 {
			o.limited = true
			return
		}
		t = &recentSize{}
		o.traffic[k] = t
	}
	if math.MaxUint64-t.up < u || math.MaxUint64-t.down < d || math.MaxUint64-u < d {
		o.limited = true
		return
	}
	t.up += u
	t.down += d
	if math.MaxUint64-t.up < t.down {
		o.limited = true
		return
	}
	// Every current rule measures uploads. A big download from another
	// host of the same service must not become the example upload peer.
	weight := u
	if t.peer == "" || weight > t.biggest {
		t.biggest = weight
		t.peer = peer
		t.domain = domain
	}
}
func (b *behavior) learn(start int64, o observation) []behaviorAlert {
	if b.devices == nil {
		b.devices = map[address]*deviceDay{}
		b.apps = map[patternKey]int64{}
		b.known = map[patternKey]int64{}
	}
	slot := start / 300 % 288
	covered := 0
	for _, n := range b.coverage {
		covered += n
	}
	ready := covered >= 1152 && o.minutes == 5 && !o.limited
	if o.limited {
		b.fullUntil = start + 86400
		b.appFullUntil = b.fullUntil
	}
	if start%3600 == 0 || len(b.known) > 3900 || len(b.apps) > 960 {
		for _, table := range []map[patternKey]int64{b.known, b.apps} {
			for k, t := range table {
				if t < start-86400 {
					delete(table, k)
				}
			}
		}
		for k, v := range b.devices {
			if v.last < start-86400 {
				delete(b.devices, k)
			}
		}
	}
	var alerts []behaviorAlert
	type baseline struct {
		count int
		total uint64
	}
	baselines := map[address]baseline{}
	for k, t := range o.traffic {
		day := b.devices[k.device]
		if day == nil || !ready || day.last < start-86400 {
			continue
		}
		base, ok := baselines[k.device]
		if !ok {
			for i, seen := range day.active {
				if seen {
					base.count++
					base.total += uint64(day.kb[i])
				}
			}
			baselines[k.device] = base
		}
		if base.count < 12 {
			continue
		}
		unusual := t.up >= 50_000_000 && t.up > t.down && t.up/1000*uint64(base.count) >= 3*base.total
		emit := func(rule int, title string) {
			// The domain and peer must come from the same retained row.
			if domain := watchDomain(t.domain); domain != "" && domain != k.label && domain != t.peer {
				title += " · " + domain
			}
			alerts = append(alerts, behaviorAlert{rule, title, t.peer, k.device})
		}
		switch k.kind {
		case spike:
			mean := base.total / uint64(base.count)
			if t.up >= 50000000 && t.up/1000 >= 5*mean {
				emit(spike, fmt.Sprintf("Upload spike · %d MB in 5 min · usual %d MB", t.up/1000000, mean/1000))
			}
			if unusual && start-day.last > 6*3600 {
				complete := true
				for i := 1; i <= 72; i++ {
					if b.coverage[(int(slot)+288-i)%288] != 5 {
						complete = false
						break
					}
				}
				if complete {
					emit(returning, fmt.Sprintf("After 6 quiet hours · %d MB sent in 5 min", t.up/1000000))
				}
			}
		case destination, newApp:
			table, _, until := b.table(k.kind)
			if *until > start || table[k] >= start-86400 {
				continue
			}
			// Require unusual outbound volume. Large downloads and their
			// acknowledgements alone are weak evidence of a problem.
			if k.kind == destination && unusual {
				emit(destination, fmt.Sprintf("New destination in 24 h · %s · %d MB sent in 5 min", k.label, t.up/1_000_000))
			}
			if k.kind == newApp && unusual {
				emit(newApp, fmt.Sprintf("%s · New in 24 h · %d MB sent in 5 min", k.label, t.up/1000000))
			}
		}
	}
	// Compare before replacing the oldest slot or recording this window.
	for _, v := range b.devices {
		v.active[slot] = false
		v.kb[slot] = 0
	}
	b.coverage[slot] = o.minutes
	if o.limited {
		b.coverage[slot] = 0
		return nil
	}
	for k, t := range o.traffic {
		if k.kind != spike {
			table, limit, until := b.table(k.kind)
			if _, ok := table[k]; ok || len(table) < limit {
				table[k] = start
			} else {
				*until = start + 86400
			}
			continue
		}
		day := b.devices[k.device]
		if day == nil {
			if len(b.devices) >= 128 {
				continue
			}
			day = &deviceDay{}
			b.devices[k.device] = day
		}
		day.last = start
		if o.minutes == 5 {
			day.active[slot] = true
			day.kb[slot] = uint32(min(t.up/1000, uint64(math.MaxUint32)))
		}
	}
	sort.Slice(alerts, func(i, j int) bool {
		a, c := alerts[i], alerts[j]
		if a.rule != c.rule {
			return a.rule < c.rule
		}
		if a.device.scope != c.device.scope {
			return a.device.scope < c.device.scope
		}
		if a.device.ip != c.device.ip {
			return a.device.ip < c.device.ip
		}
		return a.title < c.title
	})
	return alerts[:min(len(alerts), 16)]
}

func (st *Store) observe(ctx context.Context, id string, now time.Time, b *behavior) error {
	// Allow the minute writer two minutes to close the block.
	latest := now.UTC().Add(-2*time.Minute).Truncate(5*time.Minute).Unix() - 300
	if b.cursor == 0 || latest-b.cursor > 86400 || b.cursor > latest+300 {
		*b = behavior{cursor: latest - 86400}
	}
	var d detailDecoder
	for steps := 0; steps < 6 && b.cursor <= latest; steps++ {
		start := b.cursor
		rows, err := st.reader.QueryContext(ctx, "SELECT body FROM breakdown WHERE dataset=? AND stamp>=? AND stamp<? ORDER BY stamp", id, start, start+300)
		if err != nil {
			return err
		}
		o := observation{traffic: map[patternKey]*recentSize{}}
		for rows.Next() {
			var body []byte
			if err = rows.Scan(&body); err != nil {
				rows.Close()
				return err
			}
			raw, ok := d.read(body)
			if !ok || !d.decode(raw, "", "") {
				continue
			}
			o.minutes++
			for _, r := range d.rows {
				dev := address{string(r.fields[0]), string(r.fields[1])}
				peer := string(r.fields[4])
				domain := string(r.fields[2])
				o.add(patternKey{dev, spike, ""}, peer, domain, r.up, r.down)
				if app := string(r.fields[3]); identified(app) && len(app) <= 96 {
					o.add(patternKey{dev, newApp, app}, peer, domain, r.up, r.down)
				}
				if domain == "" || domain == "Unknown" {
					domain = peer
				}
				if len(domain) > 0 && len(domain) <= 253 {
					o.add(patternKey{dev, destination, domain}, peer, domain, r.up, r.down)
				}
			}
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		alerts := b.learn(start, o)
		b.cursor += 300
		if start == latest {
			st.baseline.Store(b.snapshot(id, start))
		}
		if start != latest || len(alerts) == 0 {
			continue
		}
		tx, e := st.db.BeginTx(ctx, nil)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		for _, a := range alerts {
			// One notification per rule and device per UTC day, including restarts.
			keyID := "packet/behavior/" + key(a.device.scope, a.device.ip, a.rule, start/86400)
			revision := 1
			if a.rule == destination || a.rule == newApp || a.rule == returning {
				revision = 2
			}
			_, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport)
   VALUES(?,?,?,?,?,?,?,?,?,3,'alert','observed',1,?,'')`, id, keyID, (start+300)*1e9-1, a.device.scope, a.device.ip, a.peer, a.rule, revision, a.title, start*1e9)
			if e != nil {
				return e
			}
		}
		return tx.Commit()
	}
	return nil
}

func (b *behavior) table(kind int) (map[patternKey]int64, int, *int64) {
	if kind == newApp {
		return b.apps, 1024, &b.appFullUntil
	}
	return b.known, 4096, &b.fullUntil
}

// Publish only a small immutable view to dashboard readers.
type baselineView struct {
	dataset        string
	minutes, ready int
	apps           map[address][]string
}

func (b *behavior) snapshot(id string, start int64) *baselineView {
	v := &baselineView{dataset: id, apps: map[address][]string{}}
	for _, n := range b.coverage {
		v.minutes += n
	}
	for _, day := range b.devices {
		n := 0
		for _, active := range day.active {
			if active {
				n++
			}
		}
		if n >= 12 && v.minutes >= 1152 {
			v.ready++
		}
	}
	for k, last := range b.apps {
		if last > start-86400 {
			v.apps[k.device] = append(v.apps[k.device], k.label)
		}
	}
	for dev, names := range v.apps {
		sort.Strings(names)
		v.apps[dev] = names[:min(5, len(names))]
	}
	return v
}
func (st *Store) SeenApps(id, scope, ip string) []string {
	v := st.baseline.Load()
	if v == nil || v.dataset != id {
		return nil
	}
	return v.apps[address{scope, ip}]
}
