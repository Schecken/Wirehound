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
	var revision int64
	var title string
	if err := st.db.QueryRow("SELECT revision,title FROM signature WHERE rule=?", destination).Scan(&revision, &title); err != nil || revision != 2 || title != "New destination in 24 h · new.example · 75 MB sent in 5 min" {
		t.Fatal(revision, title, err)
	}

	if err := st.db.QueryRow("SELECT title FROM signature WHERE rule=?", newApp).Scan(&title); err != nil || title != "Video · New in 24 h · 75 MB sent in 5 min · new.example" {
		t.Fatal(title, err)
	}
	if a := st.SeenApps("lab", dev.scope, dev.ip); len(a) != 2 || a[1] != "Video" || st.SeenApps("other", dev.scope, dev.ip) != nil {
		t.Fatal(a)
	}
}

func TestAlertExplanation(t *testing.T) {
	if got := alertExplanation("packet/behavior/test", 9900025, 1, "alert", "observed"); got != "At least 10 MB in 5 minutes with a destination unseen on this device in the previous 24 hours." {
		t.Fatal(got)
	}
	if got := alertExplanation("packet/external/test", 9900025, 1, "blocked", "drop"); got != "Rule 9900025 · drop" {
		t.Fatal(got)
	}
}

func TestUnfamiliarDestinationUploads(t *testing.T) {
	const now int64 = 1800000000
	dev := address{"lan", "192.0.2.2"}
	key := patternKey{dev, destination, "example.test"}
	for _, tc := range []struct {
		name     string
		up, down uint64
		want     bool
	}{
		{"ordinary download", 1_000_000, 47_000_000, false},
		{"large download", 60_000_000, 800_000_000, false},
		{"under floor", 49_999_999, 0, false},
		{"at floor", 50_000_000, 0, true},
		{"under baseline", 59_999_999, 0, false},
		{"equal directions", 60_000_000, 60_000_000, false},
		{"unusual upload", 60_000_000, 59_999_999, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b behavior
			usual := uint64(20_000_000)
			if tc.up <= 50_000_000 {
				usual = 1_000_000
			}
			for i := 288; i > 0; i-- {
				b.learn(now-int64(i)*300, observation{minutes: 5, traffic: map[patternKey]*recentSize{{dev, spike, ""}: {up: usual}}})
			}
			o := observation{minutes: 5, traffic: map[patternKey]*recentSize{}}
			o.add(key, "198.51.100.1", key.label, 0, tc.down)
			o.add(key, "198.51.100.2", key.label, tc.up, 0)
			got := b.learn(now, o)
			if (len(got) > 0) != tc.want {
				t.Fatal(got)
			}
			if tc.want && (len(got) != 1 || got[0].rule != destination || got[0].peer != "198.51.100.2") {
				t.Fatal(got)
			}
			o.traffic[key] = &recentSize{up: 90_000_000}
			if got := b.learn(now+300, o); len(got) > 0 {
				t.Fatal("already seen", got)
			}
		})
	}
}

func TestRoutineDownloadDoesNotAlert(t *testing.T) {
	const start int64 = 1800000000
	dev := address{"lan", "192.0.2.1"}
	var b behavior
	for i := 288; i > 0; i-- {
		o := observation{minutes: 5, traffic: map[patternKey]*recentSize{}}
		if i > 72 {
			o.add(patternKey{dev, spike, ""}, "198.51.100.1", "", 1000000, 0)
		}
		b.learn(start-int64(i)*300, o)
	}
	o := observation{minutes: 5, traffic: map[patternKey]*recentSize{}}
	for _, k := range []patternKey{{dev, newApp, "Updates"}, {dev, spike, ""}, {dev, destination, "updates.example"}} {
		o.add(k, "198.51.100.1", "updates.example", 250000, 150000000)
	}
	if got := b.learn(start, o); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAppUploadExampleUsesOutboundTraffic(t *testing.T) {
	key := patternKey{address{"lan", "192.0.2.1"}, newApp, "Storage"}
	o := observation{traffic: map[patternKey]*recentSize{}}
	o.add(key, "198.51.100.1", "download.example", 0, 42000000)
	o.add(key, "198.51.100.2", "upload.example", 35000000, 0)
	o.add(key, "198.51.100.3", "second.example", 32000000, 0)
	if got := o.traffic[key]; got.peer != "198.51.100.2" || got.domain != "upload.example" {
		t.Fatal(got)
	}
}
