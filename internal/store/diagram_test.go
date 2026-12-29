package store

import (
	"compress/zlib"
	"io"
	"math/big"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
)

func TestDiagramAddressReuse(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	start := time.Date(2026, 1, 2, 9, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "reuse", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	client := netip.MustParseAddr("192.0.2.10")
	port := uint16(443)
	for i, labels := range []passive.Labels{
		{MAC: "02:00:00:00:00:10", Name: "office-printer.local", Reason: "mDNS · hostname"},
		{MAC: "02:00:00:00:00:11"},
	} {
		at := start.Add(time.Duration(i+1) * time.Second)
		b.Flows = append(b.Flows, model.Flow{
			Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/test0",
			Epoch: "one", Generation: "one", ID: strconv.Itoa(i + 1), Start: at, End: at, Received: at,
			Src: client, Dst: netip.MustParseAddr("198.51.100.1"), DstPort: &port, Protocol: 6,
			Counter: "delta", Final: true, Basis: "ip", Bytes: 200, Packets: 1,
		})
		b.Labels = append(b.Labels, labels)
	}
	if _, err := st.Commit(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	for _, layout := range []string{"wires", "devices", "live"} {
		q := model.LocalQuery{Layout: layout, Filter: model.Filter{Dataset: b.Dataset, From: &start, To: &end}}
		if layout == "live" {
			q.Layout, q.DiagramAt, q.To = "wires", end, nil
		}
		got, err := st.Local(t.Context(), q)
		if err != nil || len(got.Hosts) != 1 {
			t.Fatalf("%s: %v %v", layout, got.Hosts, err)
		}
		h := got.Hosts[0]
		if h.Name != "" || h.Icon != "device" || h.MAC != "" {
			t.Errorf("%s attributed a mixed address: %+v", layout, h)
		}
	}
}

func TestHistoricalDiagramMatchesSQL(t *testing.T) {
	ctx := t.Context()
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	from := now.Add(-time.Hour)
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "historical", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := 0; i < 210; i++ {
		at := from.Add(time.Duration(i) * time.Second)
		port := uint16(443)
		src, dst := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100."+strconv.Itoa(1+i%90))
		if i%7 == 0 {
			dst = netip.MustParseAddr("192.0.2.11")
			port = 9100
		}
		f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/test0", Epoch: "one", Generation: "one", ID: strconv.Itoa(i + 1), Start: at, End: at, Received: at, Src: src, Dst: dst, DstPort: &port, Protocol: 6, Counter: "delta", Final: true, Basis: "ip", Bytes: uint64(101 + i), Packets: 1}
		if i%3 == 1 {
			f.Src, f.Dst = dst, src
			f.DstPort = nil
			f.SrcPort = &port
			port = 1194
		}
		b.Flows = append(b.Flows, f)
		b.Labels = append(b.Labels, passive.Labels{Domain: []string{"a.example.org", "b.example.org", "", "device.roku.com"}[i%4]})
	}
	if _, err := st.Commit(ctx, b); err != nil {
		t.Fatal(err)
	}
	st.roster.dataset = "" // Keep the live-only roster out of the reference result.
	for _, q := range []model.LocalQuery{{}, {PeerOffset: 64}, {Focus: "192.0.2.10", Zone: "lan", Peer: "198.51.100.2"}, {Focus: "192.0.2.11", Zone: "lan"}, {RemoteOnly: true, FlowOffset: 50}} {
		q.Filter = model.Filter{Dataset: b.Dataset, From: &from, To: &now}
		q.Layout = "wires"
		got, err := st.Local(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		q.DiagramAt = now
		want, err := st.Local(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("hosts %v peers %v usage %v flows %v", reflect.DeepEqual(got.Hosts, want.Hosts), reflect.DeepEqual(got.Peers, want.Peers), reflect.DeepEqual(got.Usage, want.Usage), reflect.DeepEqual(got.Flows, want.Flows))
		}
	}
	// Replace one full minute with its exact Internet contributions. Gaps,
	// boundary records and the independently paginated flows must survive.
	minute := from.Add(time.Minute).Unix()
	build := detailBuild{}
	rows, e := st.db.Query("SELECT scope,local_addr,domain,service,peer,direction,bytes_decimal FROM contribution WHERE dataset=? AND end_ns>=? AND end_ns<? AND direction IN ('upload','download')", b.Dataset, minute*1e9, (minute+60)*1e9)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var k detailKey
		var dir string
		var n int64
		if e = rows.Scan(&k[0], &k[1], &k[2], &k[3], &k[4], &dir, &n); e != nil {
			t.Fatal(e)
		}
		build.add(minute, k, dir, big.NewInt(n))
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	rows.Close()
	m := build[minute]
	if _, e = st.db.Exec("INSERT OR REPLACE INTO dashboard_minute VALUES(?,?,?,?)", b.Dataset, minute, m.up.String(), m.down.String()); e != nil {
		t.Fatal(e)
	}
	if _, e = st.db.Exec("INSERT OR REPLACE INTO breakdown VALUES(?,?,?)", b.Dataset, minute, m.pack(zlib.NewWriter(io.Discard))); e != nil {
		t.Fatal(e)
	}
	for _, to := range []*time.Time{nil, &now} {
		q := model.LocalQuery{Layout: "wires", Filter: model.Filter{Dataset: b.Dataset, From: &from, To: to, Scope: "lan", Client: "192.0.2.10"}}
		a, e := st.Local(ctx, q)
		if e != nil {
			t.Fatal(e)
		}
		q.DiagramAt = now
		ref, e := st.Local(ctx, q)
		if e != nil {
			t.Fatal(e)
		}
		if !a.InternetSummary || a.Usage.Upload != ref.Usage.Upload || a.Usage.Download != ref.Usage.Download || !reflect.DeepEqual(a.Flows, ref.Flows) {
			t.Fatalf("summary %v, totals %s vs %s", a.InternetSummary, a.Usage.Total, ref.Usage.Total)
		}
	}
	// Look back only into this dataset. Never change an alert's direct label.
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stamp := now.Unix() - 60
	peer := "198.51.100.1"
	d := detailBuild{}
	for _, name := range []string{"z.example.org", "a.example.org"} {
		d.add(stamp, detailKey{"lan", "192.0.2.10", name, "Unknown", peer}, "upload", big.NewInt(23))
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO dashboard_minute VALUES(?,?,?,?)", b.Dataset, stamp, "46", "0"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO breakdown(dataset,stamp,body) VALUES(?,?,?)", b.Dataset, stamp, d[stamp].pack(zlib.NewWriter(io.Discard))); err != nil {
		t.Fatal(err)
	}
	p := model.CountryPage{Events: []model.CountryEvent{{Last: now.Format(time.RFC3339), Peer: peer}}, Mutes: []model.CountryMute{{Code: "HK", Target: "z.example.org"}}}
	countryContext(ctx, tx, b.Dataset, "HK", &p)
	if p.Events[0].Domain != "" || !reflect.DeepEqual(p.Events[0].Related, []string{"z.example.org", "a.example.org"}) {
		t.Fatal(p)
	}
}
