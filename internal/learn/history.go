package learn

import (
	"encoding/binary"
	"slices"
	"time"
)

const Days = 30
const retention = Days * 86400

// The code for each category is stable on disk. Votes contain no endpoints.
var categories = []string{"Streaming", "Music", "Gaming", "Storage", "Messaging", "Social", "Updates", "Meetings", "Email", "Development", "AI", "Browsing", "Smart home"}

type History struct {
	Samples []Sample
	Last    [201]int64 // most recent validation evidence for each active leaf
}

func order(a, b Sample) int {
	if a.Second != b.Second {
		if a.Second < b.Second {
			return -1
		}
		return 1
	}
	if a.Shape != b.Shape {
		return a.Shape - b.Shape
	}
	if a.Category == b.Category {
		return 0
	}
	if a.Category < b.Category {
		return -1
	}
	return 1
}

// Pack uses six bytes per distinct vote, including its ten-second bucket.
func (h History) Pack() []byte {
	b := make([]byte, 0, 6*len(h.Samples))
	for _, s := range h.Samples {
		b = binary.LittleEndian.AppendUint32(b, uint32(s.Second/10))
		b = append(b, byte(s.Shape), byte(slices.Index(categories, s.Category)))
	}
	return b
}
func (h *History) Unpack(b []byte) bool {
	if len(b)%6 != 0 || len(b) > 6*Limit {
		return false
	}
	rows := make([]Sample, 0, len(b)/6)
	for len(b) > 0 {
		if b[4] == 0 || b[4] > 200 || int(b[5]) >= len(categories) {
			return false
		}
		s := Sample{int64(binary.LittleEndian.Uint32(b)) * 10, int(b[4]), categories[b[5]]}
		if len(rows) > 0 && order(rows[len(rows)-1], s) >= 0 {
			return false
		}
		rows = append(rows, s)
		b = b[6:]
	}
	h.Samples = rows
	return true
}

// Advance creates a new snapshot. Never change the active state before
// durable replacement. A replay or a restart cannot multiply evidence.
func (h History) Advance(rows []Sample, prior *Model, now time.Time) (History, *Model) {
	end := now.Unix()
	cutoff := end - retention
	votes := make([]Sample, 0, len(h.Samples)+min(len(rows), Limit))
	for _, batch := range [][]Sample{h.Samples, rows[:min(len(rows), Limit)]} {
		for _, s := range batch {
			if s.Second < 0 || s.Second > end || s.Shape < 1 || s.Shape > 200 {
				continue
			}
			s.Second = s.Second / 10 * 10
			s.Category = Category(s.Category)
			if s.Second > cutoff && s.Category != "" {
				votes = append(votes, s)
			}
		}
	}
	slices.SortFunc(votes, order)
	votes = slices.Compact(votes)
	if len(votes) > Limit {
		votes = votes[len(votes)-Limit:]
	}
	h.Samples = slices.Clone(votes)
	fresh := Fit(votes)
	// A new category may occur entirely in the long window's validation
	// period. Give the last day its own chronological holdout. Never double
	// count a pattern or displace a qualified long-term rule this way.
	var daily *Model
	if start, _ := slices.BinarySearchFunc(votes, Sample{Second: end - 86400}, order); start > 0 && start < len(votes) {
		daily = Fit(votes[start:])
	}
	var leaves [201]Leaf
	var latest [201]int64
	var recent [201][]string
	for i := len(votes) - 1; i >= 0; i-- {
		v := votes[i]
		k := v.Shape
		if len(recent[k]) < 20 {
			recent[k] = append(recent[k], v.Category)
		}
		if len(recent[k]) == 1 {
			latest[k] = v.Second
		}
	}
	if prior != nil {
		for _, l := range prior.Leaves {
			k := l.Shape
			// A legacy or imported model gets one grace period on first training.
			if h.Last[k] == 0 {
				h.Last[k] = end
			}
			if h.Last[k] > cutoff && h.Last[k] <= end {
				leaves[k] = l
			}
		}
	}
	if daily != nil {
		for _, l := range daily.Leaves {
			leaves[l.Shape] = l
			h.Last[l.Shape] = latest[l.Shape]
		}
	}
	if fresh != nil {
		for _, l := range fresh.Leaves {
			k := l.Shape
			leaves[k] = l
			h.Last[k] = latest[k]
		}
	}
	m := &Model{Version: 1}
	for k, l := range leaves {
		if l.Shape == 0 {
			h.Last[k] = 0
			continue
		}
		// Suppress a stale or conflicting label even if the full window still
		// favours it. Missing observations alone are not a contradiction.
		n := len(recent[k])
		hits := 0
		for _, c := range recent[k] {
			if c == l.Category {
				hits++
			}
		}
		if n >= 3 && hits*10 < n*9 {
			h.Last[k] = 0
			continue
		}
		m.Leaves = append(m.Leaves, l)
		m.Examples += l.Support + l.Checked
		m.Validation += l.Checked
	}
	// A carried leaf can have evidence that has fallen outside the vote cap.
	// Bound exported support by evicting oldest validations first.
	for m.Examples > Limit {
		i := 0
		for j, l := range m.Leaves {
			if h.Last[l.Shape] < h.Last[m.Leaves[i].Shape] {
				i = j
			}
		}
		l := m.Leaves[i]
		h.Last[l.Shape] = 0
		m.Examples -= l.Support + l.Checked
		m.Validation -= l.Checked
		m.Leaves = slices.Delete(m.Leaves, i, i+1)
	}
	if !m.Valid() {
		return h, nil
	}
	return h, m
}
