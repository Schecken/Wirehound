package store

import (
	"compress/zlib"
	"io"
	"math/big"
	"testing"
	"time"
)

func TestDeviceBaselines(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	st := openTest(t, cfg)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix()
	dev := address{"lan", "192.0.2.1"}
	peer := "198.51.100.2"
	seed := func() behavior {
		b := behavior{cursor: start}
		for i := 288; i > 0; i-- {
			o := observation{minutes: 5, traffic: map[patternKey]*recentSize{}}
			if i > 72 {
				o.add(patternKey{dev, spike, ""}, peer, "", 1000000, 100)
				o.add(patternKey{dev, newApp, "Known"}, peer, "", 1000000, 100)
				o.add(patternKey{address{"lan", "192.0.2.2"}, newApp, "Video"}, peer, "", 1000000, 100)
			}
			if len(b.learn(start-int64(i*300), o)) != 0 {
				t.Fatal("seed generated alert")
			}
		}
		return b
	}
	o := observation{minutes: 5, traffic: map[patternKey]*recentSize{}}
	o.add(patternKey{dev, newApp, "Known"}, peer, "", 90000000, 0)
	b := seed()
	if len(b.learn(start, o)) != 0 {
		t.Fatal("familiar app")
	}
	o.add(patternKey{dev, newApp, "Video"}, peer, "", 90000000, 0)
	b = seed()
	b.coverage = [288]int{}
	if len(b.learn(start, o)) != 0 {
		t.Fatal("coverage gap")
	}
	b = seed()
	b.fullUntil = start + 300
	if got := b.learn(start, o); len(got) != 1 || got[0].rule != newApp {
		t.Fatal(got)
	}
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	data := detailBuild{}
	data.add(start, detailKey{dev.scope, dev.ip, "new.example", "Video", peer}, "upload", big.NewInt(15000000))
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	body := data[start].pack(w)
	for i := 0; i < 5; i++ {
		if _, err := st.db.Exec("INSERT INTO dashboard_minute VALUES('lab',?,'15000000','0')", start+int64(60*i)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec("INSERT INTO breakdown VALUES('lab',?,?)", start+int64(60*i), body); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		b = seed()
		if err := st.observe(t.Context(), "lab", time.Unix(start+420, 0), &b); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM signature WHERE dataset='lab' AND dst=? AND first_ns=?", peer, start*1e9).Scan(&n); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	var title string
	if err := st.db.QueryRow("SELECT title FROM signature WHERE rule=?", newApp).Scan(&title); err != nil || title != "Video · First seen on this device in 24 h · 75 MB in 5 min · new.example" {
		t.Fatal(title, err)
	}
	if a := st.SeenApps("lab", dev.scope, dev.ip); len(a) != 2 || a[1] != "Video" || st.SeenApps("other", dev.scope, dev.ip) != nil {
		t.Fatal(a)
	}
}

func TestAlertExplanation(t *testing.T) {
	if got := alertExplanation("packet/behavior/test", 9900025, "alert", "observed"); got != "At least 10 MB in 5 minutes with a destination unseen on this device in the previous 24 hours." {
		t.Fatal(got)
	}
	if got := alertExplanation("packet/external/test", 9900025, "blocked", "drop"); got != "Rule 9900025 · drop" {
		t.Fatal(got)
	}
}
