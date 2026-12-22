package store

import (
	"math/big"
	"sync/atomic"
	"time"
	"wirehound/internal/model"
)

// The network hour slides by one minute. Reuse only closed minutes from
// the same unfiltered dataset. Writers never wait for a history query.
type hourCache struct {
	edits [60]atomic.Uint64
	epoch atomic.Uint64
	slots [60]*hourMinute
}

const (
	hourKeys     = 512
	hourKeyBytes = 32 << 10
)

type hourMinute struct {
	keyBytes       int
	dataset        string
	stamp          int64
	version, epoch uint64
	rows           []hourRow
}
type hourRow struct {
	key   [4]string
	bytes big.Int
}

func minuteSlot(stamp int64) int            { return int((stamp/60%60 + 60) % 60) }
func (c *hourCache) invalidate(stamp int64) { c.edits[minuteSlot(stamp)].Add(1) }
func (s *inspectorScan) reusable() bool {
	return s.span == "hour" && s.focus == "" && s.peer == "" && s.Filter == (model.Filter{Dataset: s.Dataset})
}

// Stop a database read at the next cached minute. Missing or crowded
// buckets always fall back to exact accounting.
func (c *hourCache) resume(s *inspectorScan) time.Time {
	from := s.result.Start
	for end := s.cursor.Truncate(time.Minute); end.After(from); end = end.Add(-time.Minute) {
		stamp := end.Unix() - 60
		i := minuteSlot(stamp)
		b := c.slots[i]
		if b == nil || b.dataset != s.Dataset || b.stamp != stamp || b.version != c.edits[i].Load() || b.epoch != c.epoch.Load() {
			continue
		}
		if !end.Equal(s.cursor) {
			return end
		}
		for j := range b.rows {
			r := &b.rows[j]
			s.addUsage(stamp*int64(time.Second), 60, r.key[0], r.key[1], r.key[2], r.key[3], &r.bytes)
		}
		s.cursor = end.Add(-time.Minute)
	}
	return from
}

type hourBuild struct {
	minutes [60]*hourMinute
	index   [60]map[[4]string]int
}

func (c *hourCache) begin(s *inspectorScan, from time.Time) *hourBuild {
	b := new(hourBuild)
	for stamp := from.Unix(); stamp+60 <= s.cursor.Unix(); stamp += 60 {
		i := minuteSlot(stamp)
		b.minutes[i] = &hourMinute{dataset: s.Dataset, stamp: stamp, version: c.edits[i].Load(), epoch: c.epoch.Load()}
	}
	return b
}
func (b *hourBuild) add(ns int64, key [4]string, n *big.Int) {
	i := minuteSlot(time.Unix(0, ns).UTC().Truncate(time.Minute).Unix())
	m := b.minutes[i]
	if m == nil {
		return
	}
	if b.index[i] == nil {
		b.index[i] = make(map[[4]string]int)
	}
	j, ok := b.index[i][key]
	if !ok {
		j = len(m.rows)
		m.keyBytes += len(key[0]) + len(key[1]) + len(key[2]) + len(key[3])
		if j >= hourKeys || m.keyBytes > hourKeyBytes {
			b.index[i] = nil
			b.minutes[i] = nil
			return
		}
		b.index[i][key] = j
		m.rows = append(m.rows, hourRow{key: key})
	}
	m.rows[j].bytes.Add(&m.rows[j].bytes, n)
}
