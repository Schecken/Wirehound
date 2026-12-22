package store

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/passive"
)

func TestCountryWatch(t *testing.T) {
	cfg := settings(t)
	st := openTest(t, cfg)
	ctx := t.Context()
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); e != nil {
		t.Fatal(e)
	}
	if st.SetCountries(ctx, "lab", []string{"CN", "CN"}) == nil {
		t.Fatal("duplicate")
	}
	if e := st.SetCountries(ctx, "lab", []string{"US", "CN"}); e != nil {
		t.Fatal(e)
	}
	st.Close()
	st = openTest(t, cfg)
	defer st.Close()
	if got, e := st.Countries(ctx, "lab"); e != nil || got != "CN,US" {
		t.Fatal(got, e)
	}
	tx, e := st.db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	w := flowWriter{tx: tx, labels: &passive.Labels{Country: "CN"}}
	if e = w.loadWatch(ctx, tx, "lab"); e != nil {
		t.Fatal(e)
	}
	f := model.Flow{Scope: "lan", End: time.Unix(120, 0), Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.2")}
	w.watchPeer(f, f.Dst.String(), "internal", "TCP", nil)
	w.watchPeer(f, f.Dst.String(), "upload", "TCP", nil)
	w.watchPeer(f, f.Dst.String(), "upload", "TCP", nil)
	f.Src, f.Dst = f.Dst, f.Src
	w.watchPeer(f, f.Src.String(), "download", "TCP", nil)
	if e = w.saveWatch(ctx, "lab"); e != nil {
		t.Fatal(e)
	}
	var n, h int
	if e = tx.QueryRow("SELECT count(*),sum(hits) FROM signature WHERE rule=9900023").Scan(&n, &h); e != nil || n != 2 || h != 3 {
		t.Fatal(n, h, e)
	}
}

func TestCountryInbox(t *testing.T) {
	cfg := settings(t)
	st := openTest(t, cfg)
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCountries(ctx, "lab", []string{"HK", "CN"}); err != nil {
		t.Fatal(err)
	}
	mute := func(code, target, op string) {
		t.Helper()
		if err := st.SetCountryMute(ctx, "lab", code, target, op); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"*.example.org", "invalid", "unknown", "10.2.3.4/32", "host/path.example"} {
		if st.SetCountryMute(ctx, "lab", "HK", target, "mute") == nil {
			t.Fatal(target)
		}
	}
	mute("HK", "News.Example.org.", "mute")
	st.Close()
	st = openTest(t, cfg)
	defer st.Close()
	f := model.Flow{Scope: "lan", End: time.Unix(120, 0), Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.2")}
	port := uint16(443)
	write := func(n int) {
		t.Helper()
		tx, e := st.db.Begin()
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		w := flowWriter{tx: tx}
		if e = w.loadWatch(ctx, tx, "lab"); e != nil {
			t.Fatal(e)
		}
		send := func(code, name string) {
			w.watchLabels = &passive.Labels{Country: code, Domain: name}
			w.watchPeer(f, f.Dst.String(), "upload", "TCP", &port)
			back := f
			back.Src, back.Dst = f.Dst, f.Src
			w.watchPeer(back, back.Src.String(), "download", "TCP", &port)
		}
		if n > 1 {
			send("CN", "news.example.org")
			send("HK", "news.example.org.evil.test")
			send("HK", "")
			for i := 0; i < n; i++ {
				f.End = f.End.Add(5 * time.Minute)
				send("HK", "news.example.org")
				send("HK", "other.example.org")
				send("HK", "other.example.org")
			}
		} else {
			send("HK", "news.example.org")
		}
		if e = w.saveWatch(ctx, "lab"); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	write(60)
	if _, err := st.db.Exec(`INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 VALUES('lab','packet/external/1',1,'lan','192.0.2.1','198.51.100.2',9900023,1,'External example',3,'alert','observed',1,1,'TCP',443)`); err != nil {
		t.Fatal(err)
	}
	inbox := func(history bool, n int) model.Summary {
		t.Helper()
		s, e := st.AlertInbox(ctx, model.Filter{Dataset: "lab"}, true, history, 0)
		if e != nil || len(s.Alerts) != n {
			t.Fatal(e, len(s.Alerts), n)
		}
		return s
	}
	s := inbox(false, 3)
	if s.Reviews[0].Country != "HK" || s.Reviews[1].Country != "CN" || s.Reviews[2].Country != "" {
		t.Fatal(s.Reviews)
	}
	seen := map[string]bool{}
	var hits int64
	for cursor := ""; ; {
		p, e := st.CountryEvents(ctx, "lab", "HK", cursor)
		if e != nil || len(p.Mutes) != 1 || len(p.Events) > 25 {
			t.Fatal(e, p.Mutes)
		}
		for _, v := range p.Events {
			if v.Domain == "news.example.org" || seen[v.ID] || v.Port == nil || *v.Port != 443 {
				t.Fatal(v)
			}
			seen[v.ID] = true
			hits += v.Hits
		}
		if p.Next == "" {
			break
		}
		cursor = p.Next
	}
	if len(seen) != 124 || hits != 244 {
		t.Fatal(len(seen), hits)
	}
	review := func(r model.AlertReview, state string) {
		t.Helper()
		if e := st.ReviewAlert(ctx, "lab", r.ID, state, r.Version); e != nil {
			t.Fatal(e)
		}
	}
	review(s.Reviews[0], "archived")
	inbox(false, 2)
	review(inbox(true, 1).Reviews[0], "open")
	mute("HK", "news.example.org", "restore")
	write(1)
	if st.ReviewAlert(ctx, "lab", s.Reviews[0].ID, "archived", s.Reviews[0].Version) == nil {
		t.Fatal("stale review")
	}
	s = inbox(false, 3)
	review(s.Reviews[0], "acknowledged")
	mute("HK", f.Dst.String(), "mute")
	write(1)
	inbox(false, 2)
	mute("HK", f.Dst.String(), "restore")
	write(1)
	inbox(false, 3)
	if _, err := st.db.Exec("DELETE FROM country_detail"); err != nil {
		t.Fatal(err)
	}
	p, err := st.CountryEvents(ctx, "lab", "HK", "")
	if err != nil || len(p.Events) != 25 || p.Events[0].Peer != "" {
		t.Fatal(err, len(p.Events))
	}
}

func TestLegacyCountryPointLookup(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	rows, err := st.reader.Query("EXPLAIN QUERY PLAN "+legacyCountryLabel, "lab", "packet/country/1")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err = rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if rows.Err() != nil || !strings.Contains(plan, "contribution_lookup (dataset=? AND scope=? AND end_ns=?)") {
		t.Fatal(plan, rows.Err())
	}
}
