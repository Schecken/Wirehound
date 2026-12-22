package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/testcapture"
)

func TestRotation(t *testing.T) {
	r := Ring{filepath.Join(t.TempDir(), "ring"), 1 << 20, 2, 2 * time.Second}
	record := func(n int) {
		t.Helper()
		s, e := r.Record(t.Context(), bytes.NewReader(testcapture.Classic(n)))
		if e != nil || s.Accepted != n {
			t.Fatal(s, e)
		}
	}
	record(6)
	m, e := r.List()
	if e != nil || len(m.Segments) != 2 || m.Expired != 1 || m.Oldest.Unix() != 1767225602 {
		t.Fatal(m, e)
	}
	first, last := m.Segments[0], m.Segments[1]
	if e = r.Pin(first.ID, true); e != nil {
		t.Fatal(e)
	}
	record(6)
	m, e = r.List()
	if e != nil || len(m.Segments) != 3 || m.Expired != 3 || !m.Segments[0].Pinned {
		t.Fatal(m, e)
	}
	if _, e = r.verified(last); !errors.Is(e, ErrGone) {
		t.Fatal(e)
	}
	if _, e = r.verified(first); e != nil {
		t.Fatal(e)
	}
	if e = r.Pin(first.ID, false); e != nil {
		t.Fatal(e)
	}
	r.Budget = 600
	record(2)
	m, e = r.List()
	if e != nil || len(m.Segments) != 1 {
		t.Fatal(m, e)
	}
	if e = os.Remove(r.path(m.Segments[0].ID)); e != nil {
		t.Fatal(e)
	}
	if m, e = r.List(); e != nil || m.Oldest != nil || len(m.Unavailable) != 1 {
		t.Fatal(m, e)
	}
}
func TestCrossFile(t *testing.T) {
	r := Ring{filepath.Join(t.TempDir(), "ring"), 1 << 20, 8, 3 * time.Second}
	if _, e := r.Record(t.Context(), bytes.NewReader(testcapture.Classic(12))); e != nil {
		t.Fatal(e)
	}
	m, e := r.List()
	if e != nil {
		t.Fatal(e)
	}
	var q Query
	for _, s := range m.Segments {
		q.Segments = append(q.Segments, s.ID)
	}
	ps, e := r.Inspect(t.Context(), q)
	if e != nil || len(ps) != 12 || ps[3].Ordinal != 1 || ps[3].Segment == ps[0].Segment {
		t.Fatal(e, len(ps))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = r.Inspect(ctx, q); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if config.TShark() == "" {
		t.Skip("trusted TShark unavailable")
	}
	q.Deep = true
	q.Filter = "udp"
	ps, e = r.Inspect(t.Context(), q)
	if e != nil || len(ps) != 8 || ps[0].Protocol != "UDP" || ps[0].Stream == "" {
		t.Fatal(e, len(ps))
	}
}

func TestVerifiedSnapshotAndDecoderLimits(t *testing.T) {
	r := Ring{filepath.Join(t.TempDir(), "ring"), 1 << 20, 8, time.Minute}
	if _, e := r.Record(t.Context(), bytes.NewReader(testcapture.Classic(20))); e != nil {
		t.Fatal(e)
	}
	m, e := r.List()
	if e != nil {
		t.Fatal(e)
	}
	first := m.Segments[0]
	start, end := first.First.Add(3*time.Second), first.First.Add(9*time.Second)
	q := Query{Segments: []string{first.ID}, From: &start, To: &end, Address: "192.168.1.20"}
	ps, e := r.Inspect(t.Context(), q)
	if e != nil || len(ps) != 2 || ps[0].Ordinal != 4 || ps[1].Ordinal != 7 {
		t.Fatal(e, len(ps))
	}
	if config.TShark() != "" {
		dir := t.TempDir()
		t.Setenv("TMPDIR", dir)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, e = dissect(ctx, ps, "udp"); e == nil {
			t.Fatal("cancelled decoder ran")
		}
		if _, e = dissect(t.Context(), ps, "invalid! display expression"); e == nil {
			t.Fatal("accepted invalid filter")
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 0 {
			t.Fatal("decoder staging survived", files, e)
		}
	}
	var output limitedOutput
	if _, e = output.Write(make([]byte, (1<<20)+1)); e == nil || output.Len() != 0 {
		t.Fatal("output bound")
	}
	raw, e := os.ReadFile(r.path(first.ID))
	if e != nil {
		t.Fatal(e)
	}
	raw[len(raw)/2] ^= 1
	if e = os.WriteFile(r.path(first.ID), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Inspect(t.Context(), q); !errors.Is(e, ErrGone) {
		t.Fatal(e)
	}
	if e = r.Pin(first.ID, true); !errors.Is(e, ErrGone) {
		t.Fatal(e)
	}
}
