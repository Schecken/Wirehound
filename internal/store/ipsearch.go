package store

import (
	"context"
	"database/sql"
	"fmt"
	"hash/maphash"
	"net/netip"
	"strings"
	"sync"
	"time"
	"wirehound/internal/model"
)

// A negative Bloom test can exclude a minute. Positives (including hash
// collisions), unfinished minutes and missing slots always use the original
// records. Neither hostnames nor traffic totals are cached here.
type addressBits [64]uint64

func (b *addressBits) add(h uint64) {
	for range 5 {
		b[h&63] |= 1 << ((h >> 6) & 63)
		h >>= 12
	}
}
func (b *addressBits) mayContain(h uint64) bool {
	for range 5 {
		if b[h&63]&(1<<((h>>6)&63)) == 0 {
			return false
		}
		h >>= 12
	}
	return true
}

type addressMinute struct {
	stamp    int64
	complete bool
	bits     addressBits
}
type addressIndex struct {
	mu      sync.Mutex
	dataset string
	seed    maphash.Seed
	slots   [addressSlots]*addressMinute
}

const minuteNS = int64(time.Minute)
const addressSlots = 1441

// Mark the slice in progress before reading. A late observation detaches
// its slot, so an earlier snapshot cannot publish a stale negative.
func (ix *addressIndex) fill(ctx context.Context, db *sql.DB, first, last int64) error {
	batch := make([]*addressMinute, last-first)
	ix.mu.Lock()
	for i := range batch {
		stamp := first + int64(i)
		batch[i] = &addressMinute{stamp: stamp}
		ix.slots[stamp%addressSlots] = batch[i]
	}
	ix.mu.Unlock()
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT end_ns/60000000000,local_addr,peer FROM contribution
 WHERE dataset=?1 AND end_ns>=?2 AND end_ns<?3
 UNION ALL SELECT DISTINCT end_ns/60000000000,local_addr,peer FROM rollup
 WHERE dataset=?1 AND end_ns>=?2 AND end_ns<?3 LIMIT 8193`, ix.dataset, first*minuteNS, last*minuteNS)
	if err != nil {
		return err
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		var minute int64
		var a, b string
		if err = rows.Scan(&minute, &a, &b); err != nil {
			return err
		}
		count++
		if count > 8192 {
			return fmt.Errorf("address window too large")
		}
		p := &batch[minute-first].bits
		p.add(maphash.String(ix.seed, a))
		p.add(maphash.String(ix.seed, b))
	}
	if err = rows.Err(); err != nil {
		return err
	}
	ix.mu.Lock()
	for i := range batch {
		batch[i].complete = true
	}
	ix.mu.Unlock()
	return nil
}

// A single low-priority worker scans closed minutes newest first. Bound the
// SQL distinct set, give the reader back between slices and throttle by work
// time. Once caught up only one newly closed minute needs reading each minute.
func (st *Store) addressWorker(ctx context.Context, id string) {
	ix := st.addresses
	if ix == nil || id != ix.dataset {
		return
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	width := 6

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			end := now.Unix() / 60

			last := end
			ix.mu.Lock()
			for last > end-1440 {
				p := ix.slots[(last-1)%addressSlots]
				if p == nil || p.stamp != last-1 {
					break
				}
				last--
			}
			if last <= end-1440 {
				ix.mu.Unlock()
				timer.Reset(15 * time.Second)

				continue
			}
			first := last - 1
			for first > end-1440 && last-first < int64(width) {
				p := ix.slots[(first-1)%addressSlots]
				if p != nil && p.stamp == first-1 {
					break
				}
				first--
			}
			ix.mu.Unlock()
			start := time.Now()
			work, stop := context.WithTimeout(ctx, 450*time.Millisecond)
			err := ix.fill(work, st.reader, first, last)
			stop()
			if err != nil && width > 1 {
				ix.mu.Lock()
				for i := first; i < last; i++ {
					ix.slots[i%addressSlots] = nil
				}
				ix.mu.Unlock()
				width /= 2
			} else if err == nil && width < 6 {
				width++
			}
			timer.Reset(max(150*time.Millisecond, 3*time.Since(start)))
		}
	}
}

type ipWindow struct{ lo, hi int64 }

func (ix *addressIndex) windows(f model.Filter) ([]ipWindow, bool) {
	if ix == nil || f.Dataset != ix.dataset || f.From == nil || f.To == nil || f.From.UnixNano() < 0 || f.To.Sub(*f.From) > 30*time.Minute {
		return nil, false
	}
	a, e := netip.ParseAddr(f.Search)
	if e != nil || a.Zone() != "" {
		return nil, false
	}
	h := maphash.String(ix.seed, a.String())
	var windows []ipWindow
	skipped := false
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for lo, end := f.From.UnixNano(), f.To.UnixNano(); lo < end; {
		minute := lo / minuteNS
		hi := min((minute+1)*minuteNS, end)
		if hi <= lo {
			hi = end
		}
		p := ix.slots[minute%addressSlots]
		if p != nil && p.stamp == minute && p.complete && !p.bits.mayContain(h) {
			skipped = true
		} else if n := len(windows); n > 0 && windows[n-1].hi == lo {
			windows[n-1].hi = hi
		} else {
			windows = append(windows, ipWindow{lo, hi})
		}
		lo = hi
	}
	return windows, skipped
}

// Keep each seek on the ordinary time index. UNION ALL is over disjoint
// ranges. The outer filter, sort, evidence correlation and limit run once.
func addressSource(table string, windows []ipWindow) string {
	tables := []string{"contribution"}
	if table == "traffic" {
		tables = append(tables, "rollup")
	}
	var parts []string
	for _, w := range windows {
		for _, t := range tables {
			parts = append(parts, fmt.Sprintf("SELECT * FROM %s WHERE dataset=?1 AND end_ns>=%d AND end_ns<%d", t, w.lo, w.hi))
		}
	}
	return "(" + strings.Join(parts, " UNION ALL ") + ") AS traffic"
}

func newAddressIndex(id string) *addressIndex {
	return &addressIndex{dataset: id, seed: maphash.MakeSeed()}
}

// Invalidate before committing, synchronized with publishing and reading
// slots. Failed writes merely force a conservative scan.
func (ix *addressIndex) commit(tx *sql.Tx, flows []model.Flow) error {
	if ix == nil || len(flows) == 0 || flows[0].Dataset != ix.dataset {
		return tx.Commit()
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for i := range flows {
		m := flows[i].End.Unix() / 60
		if m < 0 {
			continue
		}
		if p := ix.slots[m%addressSlots]; p != nil && p.stamp == m {
			ix.slots[m%addressSlots] = nil
		}
	}
	return tx.Commit()
}
