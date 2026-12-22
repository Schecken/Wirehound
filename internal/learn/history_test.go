package learn

import (
	"reflect"
	"testing"
	"time"
)

func trainingWindow(end int64, shape int, category string) []Sample {
	var rows []Sample
	for i := int64(0); i < 40; i++ {
		rows = append(rows, Sample{end - 10*i, shape, category}, Sample{end - 10*i, 2, "Music"})
	}
	return rows
}
func TestCarryAndConflict(t *testing.T) {
	at := time.Unix(1700000000, 0)
	rows := trainingWindow(at.Unix(), 1, "Streaming")
	h, m := History{}.Advance(rows, nil, at)
	if m.Lookup(1) != "Streaming" {
		t.Fatal(m)
	}
	again, m2 := h.Advance(rows, m, at.Add(time.Hour))
	if !reflect.DeepEqual(h, again) || !reflect.DeepEqual(m, m2) {
		t.Fatal("replayed votes")
	}
	later := at.Add(7 * 24 * time.Hour)
	h, m = h.Advance(trainingWindow(later.Unix(), 3, "Storage"), m, later)
	if m.Lookup(1) != "Streaming" || m.Lookup(3) != "Storage" || len(h.Samples) != 160 {
		t.Fatal("lost quiet pattern")
	}
	h, m = h.Advance([]Sample{{later.Unix(), 1, "Gaming"}, {later.Unix() - 10, 1, "Gaming"}, {later.Unix() - 20, 1, "Gaming"}}, m, later)
	if m.Lookup(1) != "" {
		t.Fatal("conflicting pattern survived")
	}
	h, m = h.Advance(nil, m, later.Add(31*24*time.Hour))
	if m != nil || len(h.Samples) != 0 {
		t.Fatal("expired")
	}
}
func TestCarryLegacyAndLearnNew(t *testing.T) {
	at := time.Unix(1700000000, 0)
	prior := Fit(trainingWindow(at.Unix()-1000, 1, "Streaming"))
	h, m := History{}.Advance(trainingWindow(at.Unix(), 3, "Storage"), prior, at)
	if !m.Valid() || m.Lookup(1) != "Streaming" || m.Lookup(3) != "Storage" {
		t.Fatal(m)
	}
	_, m = h.Advance(nil, m, at.Add(31*24*time.Hour))
	if m != nil {
		t.Fatal("legacy model did not age out")
	}
}
func TestVoteBounds(t *testing.T) {
	at := time.Unix(1700000000, 0)
	rows := make([]Sample, Limit)
	for i := range rows {
		rows[i] = Sample{at.Unix() - 10*int64(i), 1, "Music"}
	}
	h, _ := History{}.Advance(rows, nil, at)
	h, _ = h.Advance([]Sample{{at.Unix() + 10, 1, "Music"}}, nil, at.Add(10*time.Second))
	if len(h.Samples) != Limit || h.Samples[0].Second != rows[Limit-2].Second {
		t.Fatal("cap")
	}
	b := h.Pack()
	var restored History
	if !restored.Unpack(b) || !reflect.DeepEqual(h.Samples, restored.Samples) {
		t.Fatal("round trip")
	}
	if restored.Unpack(b[1:]) || restored.Unpack(append(b, b[:6]...)) {
		t.Fatal("invalid size")
	}
	b[5] = 255
	if restored.Unpack(b) {
		t.Fatal("invalid category")
	}
}

func BenchmarkRefreshFullHistory(b *testing.B) {
	at := time.Unix(1700000000, 0)
	rows := make([]Sample, Limit)
	for i := range rows {
		rows[i] = Sample{at.Unix() - 10*int64(i), i%200 + 1, []string{"Music", "Streaming"}[i%2]}
	}
	h, m := History{}.Advance(rows, nil, at)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		next, model := h.Advance(rows, m, at)
		if len(next.Samples) != Limit || !model.Valid() {
			b.Fatal("refresh")
		}
	}
}
