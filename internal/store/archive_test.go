package store

import (
	"compress/zlib"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchiveClosedDays(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "test0"
	s.History.Rollup = 1
	s.ReceiverDataset = "lab"
	st := openTest(t, s)
	ctx := t.Context()
	now := time.Date(2026, 7, 31, 12, 0, 0, 0, time.UTC)
	st.archiveTick(ctx, now)
	if _, err := os.Stat(st.archiveDir()); !os.IsNotExist(err) {
		t.Fatal("created archive by default", err)
	}
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	z := zlib.NewWriter(io.Discard)
	for _, age := range []int{0, 1, 3} {
		stamp := now.AddDate(0, 0, -age).Unix()
		run("INSERT INTO dashboard_minute VALUES('lab',?,'1024','2048')", stamp)
		if age == 3 {
			continue
		}
		b := make(detailBuild)
		k := detailKey{"lan", "192.0.2.8", "music.example", "Music", "203.0.113.2"}
		b.add(stamp, k, "upload", big.NewInt(1024))
		b.add(stamp, k, "download", big.NewInt(2048))
		run("INSERT INTO breakdown VALUES('lab',?,?)", stamp, b[stamp].pack(z))
	}
	if _, e := st.Archive(3651, ""); e == nil {
		t.Fatal("excessive retention")
	}
	if _, e := st.Archive(60, ""); e != nil {
		t.Fatal(e)
	}
	st.archiveTick(ctx, now)
	st.archiveTick(ctx, now.Add(time.Minute))
	info, e := st.Archive(-1, "2026-07-30")
	if e != nil || len(info.Dates) != 2 || info.Day.Partial || len(info.Day.Hours) != 1 || info.Day.Total.Total != "3072" || info.Day.Rankings[1].Rows[0].Name != "Music" {
		t.Fatal(info, e)
	}
	if _, e = st.Archive(-1, "../days"); e == nil {
		t.Fatal("invalid date accepted")
	}
	if info, e = st.Archive(-1, "2026-07-28"); e != nil || !info.Day.Partial {
		t.Fatal(info, e)
	}
	run("DELETE FROM dashboard_minute")
	st.Close()
	st = openTest(t, s)
	defer st.Close()
	if info, e = st.Archive(-1, "2026-07-30"); e != nil || info.Days != 60 || info.Day.Total.Upload != "1024" {
		t.Fatal(info, e)
	}
	if _, e = st.Archive(1, ""); e != nil {
		t.Fatal(e)
	}
	st.archiveTick(ctx, now)
	if _, e = st.Archive(-1, "2026-07-28"); e == nil {
		t.Fatal("expired report")
	}
	if _, e = st.Archive(0, ""); e != nil {
		t.Fatal(e)
	}
	st.archiveTick(ctx, now.AddDate(0, 0, 3))
	if _, e = st.Archive(-1, "2026-07-30"); e != nil {
		t.Fatal("disabled must preserve existing reports")
	}
	if e = os.WriteFile(filepath.Join(st.archiveDir(), "2026-07-30"), make([]byte, archiveDayBytes+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = st.Archive(-1, "2026-07-30"); e == nil {
		t.Fatal("oversized report")
	}
}
