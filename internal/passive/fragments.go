package passive

import (
	"bytes"
	"encoding/binary"
	"slices"
	"time"
)

// The monitor owns these transient prefixes. No stream data goes to storage.
type fragmentKey struct {
	webKey
	connection string
}
type fragment struct {
	prefix  []byte
	next    uint32
	until   time.Time
	spans   []quicSpan
	parts   uint8
	blocked bool
}

type quicSpan struct{ start, end int }

// Keep disjoint ranges of the same Initial's ClientHello. An identical
// retransmission is harmless. Never splice bytes through a hole or choose
// a winner when two parts disagree. Both byte and range counts are bounded.
func (f *fragment) addQUIC(offset int, b []byte) bool {
	end := offset + len(b)
	merged := quicSpan{offset, end}
	first := 0
	for first < len(f.spans) && f.spans[first].end < offset {
		first++
	}
	last := first
	for last < len(f.spans) && f.spans[last].start <= end {
		s := f.spans[last]
		lo, hi := max(s.start, offset), min(s.end, end)
		if !bytes.Equal(f.prefix[lo:hi], b[lo-offset:hi-offset]) {
			return false
		}
		merged.start, merged.end = min(merged.start, s.start), max(merged.end, s.end)
		last++
	}
	if first == last && len(f.spans) >= 16 {
		return false
	}
	f.spans = slices.Replace(f.spans, first, last, merged)
	if end > len(f.prefix) {
		data := make([]byte, end)
		copy(data, f.prefix)
		f.prefix = data
	}
	copy(f.prefix[offset:], b)
	return true
}

func (a *Applications) prefix(k fragmentKey, offset int, b []byte, seq uint32, t time.Time) string {
	if a.pending == nil {
		a.pending = make(map[fragmentKey]fragment)
	}
	if !t.Before(a.sweepAt) {
		for id, v := range a.pending {
			if !t.Before(v.until) {
				delete(a.pending, id)
			}
		}
		a.sweepAt = t.Add(time.Second)
	}
	f, known := a.pending[k]
	if k.connection != "" {
		if len(b) == 0 || offset < 0 || offset > 4096-len(b) || f.until.Sub(t) > 3*time.Second {
			return ""
		}
		if !t.Before(f.until) {
			if !known && len(a.pending) >= 128 {
				return ""
			}
			f = fragment{until: t.Add(3 * time.Second)}
		}
		if f.blocked {
			return ""
		}
		if f.parts >= 32 || !f.addQUIC(offset, b) {
			// Conflicting evidence cannot be revived by a later retransmit.
			a.pending[k] = fragment{until: f.until, blocked: true}
			return ""
		}
		f.parts++
		if s := f.spans[0]; s.start == 0 {
			record := append([]byte{22, 3, 3, byte(s.end >> 8), byte(s.end)}, f.prefix[:s.end]...)
			if name := helloName(record); name != "" {
				delete(a.pending, k)
				return name
			}
		}
		a.pending[k] = f
		return ""
	}
	if offset < 0 {
		if !t.Before(f.until) || seq != f.next {
			return ""
		}
		offset = len(f.prefix)
	}
	if offset == 0 {
		delete(a.pending, k)
		if len(a.pending) >= 128 {
			return ""
		}
		f = fragment{until: t.Add(3 * time.Second)}
	}
	if offset < 0 || offset != len(f.prefix) || !t.Before(f.until) || len(b) == 0 || offset+len(b) > 4096 {
		return ""
	}
	f.prefix = append(f.prefix, b...)
	f.next = seq + uint32(len(b))
	data := f.prefix
	name := helloName(data)
	if name != "" || len(data) >= 5 && len(data) >= 5+int(binary.BigEndian.Uint16(data[3:])) {
		delete(a.pending, k)
	} else {
		a.pending[k] = f
	}
	return name
}
func (a *Applications) tlsPart(id webKey, b []byte, seq uint32, t time.Time) string {
	offset := -1
	if len(b) >= 6 && b[0] == 22 && b[1] == 3 && b[5] == 1 {
		offset = 0
	}
	return a.prefix(fragmentKey{id, ""}, offset, b, seq, t)
}

// PendingPrefix is a fast path for the single monitor goroutine. Sequence
// and connection matching remain in prefix, including expiry and size limits.
func (o *Observer) PendingPrefix() bool {
	a := o.applications()
	return a != nil && len(a.pending) > 0
}
