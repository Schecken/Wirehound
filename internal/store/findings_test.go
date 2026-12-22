package store

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"
	"wirehound/internal/delivery"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

type fakeDestination struct {
	messages []delivery.Message
	outage   bool
}

func (d *fakeDestination) Send(_ context.Context, _ policy.Route, m delivery.Message) (time.Duration, error) {
	if d.outage {
		d.outage = false
		return 2 * time.Minute, errors.New("fake provider error")
	}
	d.messages = append(d.messages, m)
	return 0, nil
}
func TestTVPolicy(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	defer func() { st.Close() }()
	cfg, e := policy.Load("../../contracts/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	cfg.Routes[0].Recovery = true
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := source.Batch{Dataset: "tv", Live: true, Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, Next: source.Position{Line: 1}}
	for i, minute := range []int{0, 3, 8} {
		at := base.Add(time.Duration(minute) * time.Minute)
		b.Flows = append(b.Flows, model.Flow{Dataset: "tv", Source: "v9/test", Epoch: "1", ID: strconv.Itoa(i), Scope: "lan", End: at, Start: at, Received: at, Src: netip.MustParseAddr("192.168.1.20"), Dst: netip.MustParseAddr("198.51.100.7"), Basis: "ip", Bytes: 100, Packets: 1, Counter: "delta", Protocol: 6})
	}
	if _, e = st.Commit(ctx, b); e != nil {
		t.Fatal(e)
	}
	if e = st.FeedHealth(ctx, "tv", source.FeedStats{Last: base}); e != nil {
		t.Fatal(e)
	}
	if p, e := st.Evaluate(ctx, "tv", cfg, false); e != nil || p.Insufficient == 0 || p.Matches != 0 {
		t.Fatal(p, e)
	}
	if _, e = st.Evidence(ctx, "../../contracts/evidence.ndjson", "tv", "lan", false); e != nil {
		t.Fatal(e)
	}
	for _, apply := range []bool{false, true} {
		p, e := st.Evaluate(ctx, "tv", cfg, apply)
		if e != nil || p.Matches != 3 || p.Findings != 1 || p.Immediate != 1 || p.Digests != 1 || p.DigestEvents != 3 || p.Suppressed != 2 {
			t.Fatal(p, e)
		}
	}
	st.Close()
	st = openTest(t, s)
	p, e := st.Evaluate(ctx, "tv", cfg, true)
	if e != nil || p.Replayed != 3 || p.Immediate != 0 {
		t.Fatal(p, e)
	}
	dest := &fakeDestination{outage: true}
	for _, step := range []struct {
		elapsed time.Duration
		worked  bool
	}{{0, true}, {time.Minute, false}, {2 * time.Minute, true}, {24 * time.Hour, true}, {25 * time.Hour, false}} {
		ok, e := st.Dispatch(ctx, cfg, base.Add(step.elapsed), dest)
		if e != nil || ok != step.worked {
			t.Fatal(step, ok, e)
		}
	}
	if len(dest.messages) != 2 || dest.messages[1].Count != 3 {
		t.Fatal(dest)
	}
	var fid string
	if e = st.db.QueryRow("SELECT id FROM finding WHERE hits=3").Scan(&fid); e != nil {
		t.Fatal(e)
	}
	if st.DatasetAction(ctx, "other", fid, "acknowledged", base, base.Add(time.Hour)) == nil {
		t.Fatal("unrelated dataset changed")
	}
	for _, action := range []string{"acknowledged", "suppressed", "resolved", "resolved"} {
		if e = st.DatasetAction(ctx, "tv", fid, action, base, base.Add(time.Hour)); e != nil {
			t.Fatal(e)
		}
	}
	if ok, err := st.Dispatch(ctx, cfg, base.Add(26*time.Hour), dest); err != nil || !ok || len(dest.messages) != 3 || dest.messages[2].Mode != "recovery" {
		t.Fatal(ok, err, dest)
	}
	if e = st.Action(ctx, fid, "archived", base.Add(27*time.Hour), time.Time{}); e != nil {
		t.Fatal(e)
	}
	if _, e = st.Evidence(ctx, "../../contracts/eve.ndjson", "tv", "lan", true); e != nil {
		t.Fatal(e)
	}
	if p, e = st.Evaluate(ctx, "tv", cfg, true); e != nil || p.Findings != 1 {
		t.Fatal(p, e)
	}
	summary, e := st.Summary(ctx, model.Filter{Dataset: "tv", Client: "Test TV", Domain: "media.test", Service: "Streaming"})
	if e != nil || summary.Total != "300" || summary.Unknown != "0" || len(summary.Findings) != 2 || len(summary.Deliveries) != 3 {
		t.Fatal(summary, e)
	}
}

func TestOfflineNeverDispatch(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	defer st.Close()
	imp := source.Importer{Settings: s, Sink: st, Now: time.Now}
	if _, e := imp.Run(ctx, "../../contracts/flow.ndjson", "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); e != nil {
		t.Fatal(e)
	}
	if _, e := st.Evidence(ctx, "../../contracts/evidence.ndjson", "demo", "lan", false); e != nil {
		t.Fatal(e)
	}
	cfg, e := policy.Load("../../contracts/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	p, e := st.Evaluate(ctx, "demo", cfg, true)
	if e != nil || !p.Offline || p.DigestEvents != 3 {
		t.Fatal(p, e)
	}
	dest := &fakeDestination{}
	if ok, e := st.Dispatch(ctx, cfg, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), dest); ok || e != nil || len(dest.messages) != 0 {
		t.Fatal(ok, e)
	}
}

func TestFindingTitles(t *testing.T) {
	v := policy.Event{Service: "Example"}
	for _, tc := range []struct {
		r    policy.Rule
		want string
	}{
		{policy.Rule{Kind: "upload", Threshold: 50000000, WindowMinutes: 5}, "Upload limit reached · 50 MB in 5 min"},
		{policy.Rule{Kind: "tracker", Value: "metrics.example"}, "Matched your tracker list · metrics.example"},
		{policy.Rule{Kind: "signature"}, "Example rule"},
	} {
		if got := findingTitle(tc.r, v, "Example rule"); got != tc.want {
			t.Fatal(got)
		}
	}
}
