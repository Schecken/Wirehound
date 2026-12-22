package source

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
)

type monitorWriter struct {
	commit func(context.Context, Batch) error
	health func(FeedStats) error
}

func (s monitorWriter) Commit(ctx context.Context, b Batch) (Stats, error) {
	return Stats{}, s.commit(ctx, b)
}

func (s monitorWriter) FeedHealth(_ context.Context, _ string, f FeedStats) error {
	return s.health(f)
}

func TestWriteWindowRetry(t *testing.T) {
	b := Batch{Flows: make([]model.Flow, 257), Labels: make([]passive.Labels, 257),
		Alerts: []PacketAlert{{ID: "first", Flow: 1}, {ID: "last", Flow: 256}}}
	b.Flows[256].ID = "end"
	var calls, reports int
	sink := monitorWriter{func(ctx context.Context, got Batch) error {
		calls++
		if len(got.Alerts) != 1 || len(got.Labels) != len(got.Flows) {
			t.Fatal(got.Alerts)
		}
		if calls == 1 {
			if len(got.Flows) != 256 || got.Alerts[0].ID != "first" || got.Alerts[0].Flow != 1 {
				t.Fatal("wrong first chunk")
			}
			return nil
		}
		if len(got.Flows) != 1 || got.Flows[0].ID != "end" || got.Alerts[0].ID != "last" || got.Alerts[0].Flow != 0 {
			t.Fatal("changed identity or alert association on retry")
		}
		if calls == 2 {
			return fmt.Errorf("write: %w", context.DeadlineExceeded)
		}
		return ctx.Err()
	}, func(f FeedStats) error {
		reports++
		if f.Records != 257 {
			t.Fatal(f)
		}
		if reports == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}}
	if err := writeWindow(t.Context(), sink, b, FeedStats{Records: 257}); err != nil || calls != 3 || reports != 2 {
		t.Fatal(err, calls, reports)
	}
	for _, failure := range []error{context.DeadlineExceeded, errors.New("disk unavailable"), context.Canceled} {
		calls = 0
		sink.commit = func(context.Context, Batch) error { calls++; return failure }
		err := writeWindow(t.Context(), sink, Batch{Flows: b.Flows[:1], Labels: b.Labels[:1]}, FeedStats{})
		want := 1
		if failure == context.DeadlineExceeded {
			want = 2
		}
		if !errors.Is(err, failure) || calls != want || reports != 2 {
			t.Fatal(err, calls, reports)
		}
	}
}

type stalledReader struct {
	block           []byte
	cancel          context.CancelFunc
	started, resume chan struct{}
	reads           int
}

func (*stalledReader) Close() error { return nil }
func (d *stalledReader) ReadBlock() ([]byte, uint32, error) {
	d.reads++
	switch d.reads {
	case 2:
		select {
		case <-d.started:
		case <-time.After(2 * time.Second):
			return nil, 0, errors.New("writer never started")
		}
	case 5:
		d.cancel()
		close(d.resume)
	}
	return d.block, 0, nil
}

func TestMonitorDrainsWhileWriterBlocked(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &stalledReader{fixtureBlock(t, 12), cancel, make(chan struct{}), make(chan struct{}), 0}
	m := Monitor{Dataset: "test", Scope: "lan", Interface: "test0", Reader: d, Limit: 64}
	var commits, reports int
	var packets uint64
	var last FeedStats
	sink := monitorWriter{func(ctx context.Context, b Batch) error {
		commits++
		if commits == 1 {
			close(d.started)
			select {
			case <-d.resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		for _, f := range b.Flows {
			packets += f.Packets
		}
		return nil
	}, func(f FeedStats) error { reports++; last = f; return nil }}
	now := time.Unix(1770000000, 0)
	err := m.run(ctx, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, sink, func() time.Time {
		now = now.Add(time.Second)
		return now
	})
	if err != nil || commits != 2 || reports != 2 || packets != 60 || last.Datagrams != 60 || last.Records != 12 {
		t.Fatal(err, commits, reports, packets, last)
	}
}
