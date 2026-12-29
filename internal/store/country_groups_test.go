package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"wirehound/internal/policy"
)

func TestCountryGroups(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	st.ReplaceAdList(policy.AdList{"metrics.example.org": {Category: "Analytics", Provider: "Test counters"}})
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	n := 0
	const host, peer = "192.0.2.1", "198.51.100.5"
	const site = "metrics.example.org"
	add := func(sec, hits int, scope, src, dst, name, proto string, port any, reviewed bool) {
		t.Helper()
		n++
		id := fmt.Sprintf("packet/country/%04d", n)
		at := time.Unix(int64(sec), 0).UnixNano()
		if _, e := tx.Exec(`INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
			VALUES('lab',?,?,?,?,?,9900023,1,'Country watch · HK',3,'alert','observed',?,?,?,?)`, id, at, scope, src, dst, hits, at, proto, port); e != nil {
			t.Fatal(e)
		}
		if name != "legacy" {
			if _, e := tx.Exec("INSERT INTO country_detail VALUES('lab',?,?,?)", id, peer, name); e != nil {
				t.Fatal(e)
			}
		}
		if reviewed {
			if _, e := tx.Exec("INSERT INTO alert_review VALUES('lab',?,?,?,'archived')", id, at, hits); e != nil {
				t.Fatal(e)
			}
		}
	}
	add(120, 80, "lan", host, peer, site, "TCP", 443, true)
	add(301, 5, "lan", host, peer, site, "TCP", 443, false)
	add(599, 3, "lan", peer, host, site, "TCP", 443, false)
	add(600, 2, "lan", host, peer, site, "TCP", 443, false)
	add(609, 7, "lan", peer, host, site, "TCP", 443, false)
	add(901, 1, "guest", host, peer, site, "TCP", 443, false)
	add(902, 1, "lan", host, peer, "", "TCP", 443, false)
	add(903, 1, "lan", host, peer, "other.example.org", "TCP", 443, false)
	add(904, 1, "lan", host, peer, site, "UDP", 443, false)
	add(905, 1, "lan", host, peer, site, "TCP", nil, false)
	add(906, 1, "lan", host, peer, site, "TCP", 0, false)
	add(907, 1, "lan", "192.0.2.2", peer, site, "TCP", 443, false)
	add(908, 11, "lan", host, peer, "legacy", "TCP", 443, false)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	report, e := st.CountryGroups(ctx, "lab", "HK", "open")
	if e != nil || report.Records != 12 || report.Hits != 35 || report.RepeatHits != 9 || report.UnresolvedHits != 11 || report.Limited || len(report.Groups) != 8 || report.Clients != 3 || report.Peers != 1 {
		t.Fatal(report, e)
	}
	top := report.Groups[0]
	if top.SentHits != 7 || top.ReceivedHits != 10 || top.Windows != 2 || len(top.Records) != 4 || !top.Records[0].Received || !top.PreviouslyReviewed || top.Provider != "Test counters" || top.Category != "Analytics" {
		t.Fatal(top)
	}
	if top.Pattern == nil || top.Pattern.Comparable || top.Pattern.Previous != "sent" {
		t.Fatal("reviewed direction or device comparison was wrong", top.Pattern)
	}
	for _, g := range report.Groups[1:] {
		if g.PreviouslyReviewed || g.Windows != 1 || g.RepeatHits != 0 || g.Domain != site && g.Provider != "" {
			t.Fatal(g)
		}
	}
	previous, e := st.CountryGroups(ctx, "lab", "HK", "history")
	if e != nil || previous.Hits != 80 || previous.Records != 1 || previous.RepeatHits != 0 || previous.Groups[0].PreviouslyReviewed || previous.Groups[0].Pattern != nil {
		t.Fatal(previous, e)
	}
	empty, e := st.CountryGroups(ctx, "lab", "CN", "open")
	if e != nil || empty.Records != 0 || empty.First != "" || empty.Last != "" {
		t.Fatal(empty, e)
	}
	for _, args := range [][3]string{{"lab", "hk", "open"}, {"lab", "", "history"}, {"lab", "HK", "other"}, {"", "HK", "open"}} {
		if _, e := st.CountryGroups(ctx, args[0], args[1], args[2]); e == nil {
			t.Fatal("invalid group selector accepted", args)
		}
	}
}

func TestCountryGroupBound(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	_, err := st.db.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip');
	WITH RECURSIVE samples(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM samples WHERE n<1025)
	INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
	SELECT 'lab',printf('packet/country/%04d',n),n*300000000000,'lan','192.0.2.1','198.51.100.2',9900023,1,'Country watch · CN',3,'alert','observed',2,n*300000000000,'TCP',443 FROM samples;
	INSERT INTO country_detail SELECT dataset,id,dst,'' FROM signature;`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := st.CountryGroups(t.Context(), "lab", "CN", "open")
	if err != nil || out.Records != countrySample || !out.Limited || out.Hits != 2*countrySample || out.RepeatHits != out.Hits-2 || len(out.Groups) != 1 || out.Groups[0].Windows != countrySample {
		t.Fatalf("got %d records, %d hits, %d repeats: %v", out.Records, out.Hits, out.RepeatHits, err)
	}
	rows, err := st.reader.Query("EXPLAIN QUERY PLAN "+countryGroupQuery, "lab", "Country watch · CN", countrySample+1)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c int
		var detail string
		if err := rows.Scan(&a, &b, &c, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "TEMP B-TREE") || strings.Contains(detail, "SCAN ") {
			t.Fatal("unbounded country query plan", detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
