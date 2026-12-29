package store

import (
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
)

// Use the receiver and the real day writer, including days before the watch
// was enabled. A country sighting need not involve the same site or alert.
func TestCountryReceiverHistory(t *testing.T) {
	ctx := t.Context()
	cfg := settings(t)
	cfg.ReceiverDataset, cfg.History.Days = "lab", 7
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	today := time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC)
	commit := func(offset, hours int, location, domain string) {
		t.Helper()
		batch := source.Batch{Live: true, Dataset: "lab", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Next: source.Position{Line: 1}}
		for i := 0; i < hours; i++ {
			at := today.AddDate(0, 0, offset).Add(time.Duration(i) * time.Hour)
			batch.Flows = append(batch.Flows, model.Flow{
				Dataset: "lab", Source: "interface/test0", Scope: "lan", Epoch: "1", ID: strconv.FormatInt(at.Unix(), 10),
				Start: at, End: at, Received: at, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.5"),
				Basis: "ip", Bytes: 1024, Packets: 1, Counter: "delta", Protocol: 6,
			})
			batch.Labels = append(batch.Labels, passive.Labels{MAC: "02:00:00:00:00:01", Country: location, Domain: domain})
		}
		if got, err := st.Commit(ctx, batch); err != nil || got.Accepted != hours {
			t.Fatal(got, err)
		}
		st.checkpointBook(ctx)
	}
	commit(-3, 21, "AU", "a.example.org")
	commit(-2, 21, "HK", "b.example.org")
	commit(-1, 21, "AU", "c.example.org")
	if err := st.SetCountries(ctx, "lab", []string{"HK"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCountryMute(ctx, "lab", "HK", "ignored.example.org", "mute"); err != nil {
		t.Fatal(err)
	}
	commit(0, 2, "HK", "news.example.org")
	check := func(view string) {
		t.Helper()
		before, err := st.CountryEvents(ctx, "lab", "HK", "")
		if err != nil || len(before.Mutes) != 1 || len(before.Events) != 2 {
			t.Fatal(before, err)
		}
		sample, err := st.CountryGroups(ctx, "lab", "HK", view)
		if err != nil || sample.Hits != 2 || sample.RepeatHits != 1 || len(sample.Groups) != 1 {
			t.Fatal(sample, err)
		}
		if b := sample.Groups[0].Baseline; b == nil || *b != (model.CountryBaseline{Day: today.Unix(), Days: 3, Seen: 1}) {
			t.Fatalf("unexpected comparison for %s: %+v", view, b)
		}
		after, err := st.CountryEvents(ctx, "lab", "HK", "")
		if err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(st.settings.Delivery, cfg.Delivery) {
			t.Fatal("comparison changed events, review, exceptions or delivery", err)
		}
	}
	check("open")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, cfg)
	check("open")
	s, err := st.AlertInbox(ctx, model.Filter{Dataset: "lab"}, true, false, 0)
	if err != nil || len(s.Reviews) != 1 || s.Reviews[0].Country != "HK" {
		t.Fatal(s.Reviews, err)
	}
	if err = st.ReviewAlert(ctx, "lab", s.Reviews[0].ID, "acknowledged", s.Reviews[0].Version); err != nil {
		t.Fatal(err)
	}
	check("history")
}
