package store

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func TestDailyEvidenceAttribution(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer st.Close()
	st.ReplaceAdList(policy.AdList{
		"direct.example": {Provider: "Direct", Category: "Ads"},
		"saved.example":  {Provider: "Saved", Category: "Analytics"},
	})
	at := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	b := source.Batch{Dataset: "lab", Live: true, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Next: source.Position{Line: 1}}
	peer := netip.MustParseAddr("198.51.100.10")
	// Keep observations without a passive label at the end to exercise a
	// shorter Labels slice as well as an explicitly empty Labels entry.
	cases := []struct {
		name, direct, imported, stored, method, provider string
	}{
		{"other client", "direct.example", "", "direct.example", "TLS SNI", "Direct · Ads"},
		{"expired", "direct.example", "saved.example", "direct.example", "TLS SNI", "Direct · Ads"},
		{"agreement", "direct.example", "direct.example", "direct.example", "TLS SNI", "Direct · Ads"},
		{"conflict", "direct.example", "saved.example", "saved.example", "Unverified", "Saved · Analytics"},
		{"empty label", "", "saved.example", "saved.example", "Unverified", "Saved · Analytics"},
		{"no label", "", "saved.example", "saved.example", "Unverified", "Saved · Analytics"},
		{"ambiguous", "", "direct.example", "Unknown", "Transport only", ""},
		{"unusable", "", "198.51.100.10", "198.51.100.10", "Transport only", ""},
		{"unknown", "", "", "Unknown", "Transport only", ""},
	}
	for i, c := range cases {
		client := netip.MustParseAddr("192.0.2." + strconv.Itoa(i+1))
		f := model.Flow{Dataset: b.Dataset, Source: "interface/test0", Epoch: "1", ID: c.name, Scope: "lan",
			Start: at, End: at, Received: at, Src: client, Dst: peer, Basis: "ip", Bytes: 100, Packets: 1, Counter: "delta", Protocol: 6}
		b.Flows = append(b.Flows, f)
		if c.direct != "" {
			b.Labels = append(b.Labels, passive.Labels{Domain: c.direct, Reason: "TLS SNI", Country: "AU", Service: "Test"})
		} else if c.name == "empty label" {
			b.Labels = append(b.Labels, passive.Labels{})
		}
		if c.imported == "" {
			continue
		}
		stop := at.Add(time.Minute)
		if c.name == "expired" {
			stop = at
		}
		names := []string{c.imported}
		if c.name == "ambiguous" {
			names = append(names, "saved.example")
		}
		for _, name := range names {
			if _, err := st.db.Exec("INSERT INTO evidence VALUES('lab','dns','lan',?,?,?,?,?,'test',90)",
				client.String(), peer.String(), at.Add(-time.Minute).UnixNano(), stop.UnixNano(), name); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx := t.Context()
	if stats, err := st.Commit(ctx, b); err != nil || stats.Accepted != len(cases) {
		t.Fatal(stats, err)
	}
	b.Labels[0].Domain = "later.example"
	if stats, err := st.Commit(ctx, b); err != nil || stats.Duplicates != len(cases) {
		t.Fatal(stats, err)
	}
	p, err := st.Pulse(ctx, b.Dataset, at, false)
	if err != nil || p.Today == nil || len(p.Today.Devices) != len(cases) {
		t.Fatal("missing devices", err)
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stored string
			if err := st.reader.QueryRow("SELECT domain FROM contribution WHERE dataset='lab' AND obs=?", c.name).Scan(&stored); err != nil || stored != c.stored {
				t.Fatal("retained domain", stored, err)
			}
			d := p.Today.Devices[key("lan", b.Flows[i].Src.String(), "")]
			if d == nil || d.Up != 100 || d.Down != 0 || len(d.Countries) != 0 || len(d.Apps) != 0 {
				t.Fatal("unexpected totals, country or service", d)
			}
			if d.Evidence[c.method] != 100 {
				t.Errorf("want %s, got %v", c.method, d.Evidence)
			}
			var want model.NameCoverage
			switch c.method {
			case "TLS SNI":
				want.Observed = 100
			case "Unverified":
				want.Recorded = 100
			case "Transport only":
				want.OtherTCP = 100
			}
			if d.NameCoverage == nil || *d.NameCoverage != want {
				t.Errorf("want coverage %+v, got %+v", want, d.NameCoverage)
			}
			if c.provider == "" {
				if d.Resolved != 0 || len(d.Ads) != 0 {
					t.Error("unusable name counted as resolved", d.Resolved, d.Ads)
				}
			} else if d.Resolved != 100 || d.Ads[c.provider] != 100 || len(d.Ads) != 1 {
				t.Error("lost or misattributed name", d.Resolved, d.Ads)
			}
		})
	}
}

func TestDailyEvidenceAttributionBound(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip');
 INSERT INTO evidence VALUES('lab','dns','lan','192.0.2.1','198.51.100.1',0,1,'expired.example','test',90)`); err != nil {
		t.Fatal(err)
	}
	w, err := newFlowWriter(ctx, tx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	// Leave one daily slot available without writing thousands of SQL rows.
	w.activityDelta = make([]activityDelta, 4095, 4096)
	w.activityDelta[4094].domain = "earlier.example"
	local, other, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.1")
	nets := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	at := time.Unix(1800000000, 0)
	add := func(id string, src, dst netip.Addr) {
		t.Helper()
		f := model.Flow{Dataset: "lab", Source: "interface/test0", Epoch: "1", ID: id, Scope: "lan",
			Start: at, End: at, Received: at, Src: src, Dst: dst, Basis: "ip", Bytes: 100, Packets: 1, Counter: "delta", Protocol: 6}
		w.watchLabels = &passive.Labels{Domain: id + ".example", Reason: "DNS answer"}
		if state, err := w.apply(ctx, f, nets); err != nil || state != "accepted" {
			t.Fatal(state, err)
		}
		var saved string
		if err := tx.QueryRow("SELECT domain FROM contribution WHERE dataset='lab' AND obs=?", id).Scan(&saved); err != nil || saved != w.watchLabels.Domain {
			t.Fatal("fallback not retained", saved, err)
		}
	}
	add("internal", local, other)
	add("download", peer, local)
	add("overflow", local, peer)
	if len(w.activityDelta) != 4096 || w.activityDelta[4094].domain != "earlier.example" {
		t.Fatal("internal or excess observation touched daily history")
	}
	if last := w.activityDelta[4095]; last.domain != "download.example" || last.upload || last.reason != "DNS answer" {
		t.Fatal("daily domain escaped its observation", last)
	}
}
