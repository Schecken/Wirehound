// Package learn estimates broad traffic categories from single accounting
// records. No endpoint, payload, hostname or service is a model input.
package learn

import (
	"sort"
	"strconv"
)

const Limit = 50000
const MaxFile = 32 << 10

type Sample struct {
	Second   int64
	Shape    int
	Category string
}

func Category(c string) string {
	switch c {
	case "Video":
		return "Streaming"
	case "Web":
		return "Browsing"
	case "Streaming", "Music", "Gaming", "Storage", "Messaging", "Social", "Updates", "Meetings", "Email", "Development", "AI", "Browsing", "Smart home":
		return c
	}
	return ""
}

// Shape is a fixed decision tree. Only leaf labels and support are learned.
// Do not extrapolate web traffic to arbitrary ports or tiny exchanges and ACK-sized bursts.
func Shape(proto, dir string, port int, bytes, packets string) int {
	p, e := strconv.ParseUint(packets, 10, 64)
	b, err := strconv.ParseUint(bytes, 10, 64)
	if err != nil || e != nil || p < 5 || b/p < 100 || b/p > 65535 {
		return 0
	}
	k := 0
	switch proto {
	case "UDP":
		k = 1
	case "TCP":
	default:
		return 0
	}
	switch dir {
	case "upload":
		k += 2
	case "download":
	default:
		return 0
	}
	switch port {
	case 443, 8443:
	case 80, 8080:
		k += 4
	default:
		return 0
	}
	return 1 + k*25 + 5*sort.SearchInts([]int{9, 39, 149, 599}, int(min(p, 600))) + sort.SearchInts([]int{149, 499, 999, 1299}, int(b/p))
}

type Leaf struct {
	Shape                     int
	Category                  string
	Support, Checked, Correct int
}
type Model struct {
	Version              int
	Examples, Validation int
	Leaves               []Leaf
}

func (m *Model) Valid() bool {
	if m == nil || m.Version != 1 || m.Examples < 1 || m.Examples > Limit || m.Validation < 1 || m.Validation > m.Examples || len(m.Leaves) == 0 || len(m.Leaves) > 200 {
		return false
	}
	last, support, checks := 0, 0, 0
	for _, l := range m.Leaves {
		if l.Shape <= last || l.Shape > 200 || l.Category == "" || Category(l.Category) != l.Category || l.Support < 6 || l.Support > Limit || l.Checked < 3 || l.Checked > Limit || l.Correct < 0 || l.Correct > l.Checked || l.Correct*10 < 9*l.Checked {
			return false
		}
		last = l.Shape
		support += l.Support
		checks += l.Checked
	}
	return support <= m.Examples-m.Validation && checks <= m.Validation
}
func (m *Model) Lookup(shape int) string {
	if m == nil || shape == 0 {
		return ""
	}
	i := sort.Search(len(m.Leaves), func(i int) bool { return m.Leaves[i].Shape >= shape })
	if i < len(m.Leaves) && m.Leaves[i].Shape == shape {
		return m.Leaves[i].Category
	}
	return ""
}

// Fit counts a category at most once per shape per ten seconds. Validation
// uses the latest quarter of time, separated by a full bucket. A single
// category is insufficient to learn a distinction. Unseen shapes abstain.
func Fit(samples []Sample) *Model {
	if len(samples) == 0 || len(samples) > Limit {
		return nil
	}
	type vote struct {
		bin      int64
		shape    int
		category string
	}
	seen := make(map[vote]bool, len(samples))
	lo, hi := int64(1<<62), int64(0)
	for _, s := range samples {
		c := Category(s.Category)
		if s.Second < 0 || s.Shape < 1 || s.Shape > 200 || c == "" {
			continue
		}
		b := s.Second / 10
		lo = min(lo, b)
		hi = max(hi, b)
		seen[vote{b, s.Shape, c}] = true
	}
	if hi-lo < 12 {
		return nil
	}
	cut := hi - (hi-lo)/4
	var train, check [201]map[string]int
	classes := map[string]int{}
	m := &Model{Version: 1}
	for v := range seen {
		if v.bin == cut-1 {
			continue
		}
		a := &train
		if v.bin >= cut {
			a = &check
			m.Validation++
		} else {
			classes[v.category]++
		}
		if a[v.shape] == nil {
			a[v.shape] = map[string]int{}
		}
		a[v.shape][v.category]++
		m.Examples++
	}
	diverse := 0
	for _, n := range classes {
		if n >= 6 {
			diverse++
		}
	}
	if diverse < 2 {
		return nil
	}
	for k, h := range train {
		l := Leaf{Shape: k}
		best := 0
		for c, n := range h {
			l.Support += n
			if n > best {
				best = n
				l.Category = c
			}
		}
		if l.Support < 6 || best*10 < 9*l.Support {
			continue
		}
		for _, n := range check[k] {
			l.Checked += n
		}
		l.Correct = check[k][l.Category]
		if l.Checked >= 3 && 10*l.Correct >= 9*l.Checked {
			m.Leaves = append(m.Leaves, l)
		}
	}
	if !m.Valid() {
		return nil
	}
	return m
}
