package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
)

func privacyFixture(stamp int64) *model.Daily {
	day := daily(stamp)
	day.First, day.Last = stamp+30, stamp+21*3600
	d := &model.DailyDevice{Scope: "lan", IP: "192.0.2.4", Identity: "lab-identity", First: day.First, Last: day.Last,
		Up: 400, Down: 800, Resolved: 800, Apps: map[string]uint64{}, Countries: map[string]uint64{}, Ports: map[string]uint64{}, Domains: map[string]string{}, VPN: map[string]*model.VPNActivity{},
		Ads:            map[string]uint64{"Unity · Ads": 300, "Unity · Analytics": 100, "Independent · Media · Ads": 30},
		AdUploads:      map[string]uint64{"Unity · Ads": 200, "Unity · Analytics": 0},
		AdDestinations: []model.AdDestination{{Domain: "o.isx.unity3d.com", Method: "HTTP Host", Provider: "Unity", Category: "Ads", Up: 180, Down: 20, First: stamp + 99, Last: stamp + 120, Fields: []string{"Advertising ID", "Coordinates"}}},
	}
	for i := 0; i < 12; i++ {
		d.Hours[i] = 100
	}
	day.Devices["one"] = d
	return day
}

func TestProviderChangeThreshold(t *testing.T) {
	st := &Store{}
	now := time.Date(2026, 7, 31, 1, 2, 3, 0, time.UTC)
	st.book.today = privacyFixture(now.UTC().Truncate(24 * time.Hour).Unix())
	d := st.book.today.Devices["one"]
	d.ProviderHistory = []int{2, -1, 1, 2}
	d.Ads["Example · Ads"] = 1
	d.Ads["Example · Analytics"] = 1
	d.Ads["Other · Ads"] = 1
	if len(st.ProviderChanges(now)) != 0 {
		t.Fatal("categories inflated count")
	}
	d.Ads["New · Analytics"] = 1
	if v := st.ProviderChanges(now); len(v) != 1 || v[0].Count != 5 || v[0].Typical != 2 || v[0].Days != 3 || v[0].Key != "one" {
		t.Fatal(v)
	}
	if len(st.ProviderChanges(now.Add(24*time.Hour))) != 0 {
		t.Fatal("stale comparison")
	}
	d.Limited = true
	if len(st.ProviderChanges(now)) != 0 {
		t.Fatal("partial baseline")
	}
	d.Limited = false
	d.ProviderHistory = []int{1, 2, -1}
	if len(st.ProviderChanges(now)) != 0 {
		t.Fatal("gap counted as zero")
	}
	d.ProviderHistory = []int{4, 4, 3}
	d.Ads["Additional · Analytics"] = 1
	d.Ads["New2 · Analytics"] = 1
	if len(st.ProviderChanges(now)) != 0 {
		t.Fatal("less than twice the prior count")
	}
	d.Ads["New3 · Analytics"] = 1
	if len(st.ProviderChanges(now)) != 1 {
		t.Fatal("at twice the prior count")
	}
}

func TestPrivacyComparableAndDirection(t *testing.T) {
	day := privacyFixture(86400)
	d := day.Devices["one"]
	v, ok := providerDay(day, d, true)
	if !ok || !v.Comparable || len(v.Providers) != 2 || v.Providers[0].Name != "Unity" || v.Providers[0].Total != 400 ||
		*v.Providers[0].Sent != 200 || len(v.Providers[0].Fields) != 2 || v.Providers[1].Sent != nil ||
		v.Providers[1].Name != "Independent · Media" {
		t.Fatal(v)
	}
	delete(d.AdUploads, "Unity · Analytics")
	d.Hours[0] = 0
	if v, ok = providerDay(day, d, false); !ok || v.Comparable || v.Providers[0].Sent != nil || v.Providers[0].Fields != nil {
		t.Fatal(v)
	}
	d.Hours[0] = 1
	day.Partial = true
	d.AdDestinations[0].Fields = []string{"do-not-display"}
	if v, ok = providerDay(day, d, true); !ok || v.Comparable || !v.Limited || v.Providers[0].Fields != nil {
		t.Fatal(v)
	}
	d.Resolved = 0
	if _, ok = providerDay(day, d, true); ok {
		t.Fatal("invisible day appeared measured")
	}
	d.Resolved = 800
	d.Ads["Unity · Ads"] = 801
	if _, ok = providerDay(day, d, true); ok {
		t.Fatal("provider bytes exceeded coverage")
	}
}

func TestPrivacyHistoryIdentityAndArchives(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "test0"
	s.History.Rollup = 1
	s.History.Days = 7
	s.ReceiverDataset = "lab"
	st := openTest(t, s)
	ctx := t.Context()
	stamp := time.Date(2026, 7, 31, 0, 0, 0, 0, time.UTC).Unix()
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); e != nil {
		t.Fatal(e)
	}
	st.book.today = privacyFixture(stamp)
	st.book.previous = privacyFixture(stamp - 86400)
	for i := 1; i <= 7; i++ {
		d := privacyFixture(stamp - int64(i)*86400)
		switch i {
		case 1:
			d.Devices["one"].Ads["Unity · Ads"] = 301
		case 2:
			d.Devices["one"].Identity = "new"
		case 3:
			d.Devices["one"].IP = "192.0.2.9"
		case 4:
			d.Devices["one"].Scope = "guest"
		case 5:
			d.Devices["one"].Identity = ""
		}
		if _, err := st.db.Exec("INSERT INTO device_day VALUES('lab',?,?)", d.Day, compactDaily(d)); err != nil {
			t.Fatal(err)
		}
	}
	got, e := st.PrivacyHistory(ctx, "one", stamp, 7, true)
	if e != nil || len(got) != 2 || got[0].Day != stamp-86400 || got[0].Providers[0].Total != 400 ||
		len(got[0].Providers[0].Fields) != 2 || got[1].Day != stamp-6*86400 {
		t.Fatal(e, got)
	}
	if v := st.archivePrivacy(ctx, stamp-86400); len(v) != 1 || v[0].Providers[0].Total != 400 {
		t.Fatal("archived a stale checkpoint")
	}
	st.book.retention = 5
	if v, e := st.PrivacyHistory(ctx, "one", stamp-86400, 7, true); e != nil || len(v) != 0 {
		t.Fatal("yesterday exposed stale retained details", e, v)
	}
	st.book.retention = 7
	st.book.previous.Devices["one"].Identity = ""
	got, e = st.PrivacyHistory(ctx, "one", stamp, 7, false)
	if e != nil || len(got) != 1 || got[0].Providers[0].Fields != nil {
		t.Fatal(e, got)
	}
	if _, e = st.Archive(365, ""); e != nil {
		t.Fatal(e)
	}
	past := stamp - 9*86400
	date := time.Unix(past, 0).UTC().Format(time.DateOnly)
	report := model.DailyArchive{Date: date, Privacy: savedPrivacy(privacyFixture(past), "lab")}
	write := func() {
		raw, e := encodeReport(report)
		if e != nil {
			t.Fatal(e)
		}
		if err := archiveWrite(filepath.Join(st.archiveDir(), date), raw); err != nil {
			t.Fatal(err)
		}
	}
	write()
	info, e := st.Archive(-1, date)
	if e != nil || len(info.Day.Privacy) != 1 || info.ReserveBytes != st.budget+(512<<20)+364*(archiveDayBytes+4096) || info.FreeBytes == nil {
		t.Fatal(e, info)
	}
	raw, _ := json.Marshal(info.Day)
	for _, needle := range []string{"Key", "Fields", "Advertising ID", "o.isx.", "lab-identity", "Coordinates"} {
		if strings.Contains(string(raw), needle) {
			t.Fatal("long term evidence leak", needle)
		}
	}
	got, e = st.PrivacyHistory(ctx, "one", stamp, 30, true)
	if e != nil || len(got) != 3 || got[2].Day != past || got[2].Providers[0].Fields != nil {
		t.Fatal(e, got)
	}
	// A damaged row can retain the original key while contradicting the
	// selected address or network. Don't attribute it to either device.
	original := report.Privacy[0]
	for _, pair := range [][2]string{{"guest", original.IP}, {original.Scope, "192.0.2.55"}} {
		report.Privacy[0].Scope, report.Privacy[0].IP = pair[0], pair[1]
		write()
		got, e = st.PrivacyHistory(ctx, "one", stamp, 30, true)
		if e != nil || len(got) != 2 {
			t.Fatal("conflicting archive identity", e, len(got))
		}
	}
	report.Privacy[0] = original
	report.Watches = []model.WatchTally{{Code: "HK", Hits: 2, First: past, Last: 1 << 60}}
	write()
	info, e = st.Archive(-1, date)
	if e != nil || !info.Day.WatchLimited || len(info.Day.Watches) != 0 || len(info.Day.Privacy) != 1 {
		t.Fatal("invalid watch detail damaged report")
	}
	report.Privacy[0].Providers[0].Fields = []string{"Coordinates"}
	write()
	info, e = st.Archive(-1, date)
	if e != nil || info.Day.Privacy != nil {
		t.Fatal(e, "archive included private types")
	}
	got, e = st.PrivacyHistory(ctx, "one", stamp, 30, true)
	if e != nil || len(got) != 2 {
		t.Fatal(e, got)
	}
	st.book.today.Devices["one"].Identity = ""
	if _, e = st.PrivacyHistory(ctx, "one", stamp, 7, false); e == nil {
		t.Fatal("compared an unknown device")
	}
}

func TestWatchArchiveAndBounds(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "test0"
	s.History.Rollup = 1
	s.ReceiverDataset = "lab"
	st := openTest(t, s)
	start := time.Date(2026, 7, 31, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"packet/country/a", "packet/country/b", "packet/other/c", "packet/country/d"} {
		at := start.Add(time.Duration(i+1) * time.Hour)
		if i == 3 {
			at = at.Add(24 * time.Hour)
		}
		if _, e := st.db.Exec("INSERT INTO signature(dataset,id,at,title,hits,transport,service_port) VALUES('lab',?,?,'Country watch · HK',?,'UDP',?)", id, at.UnixNano(), 3+i, 123+i); e != nil {
			t.Fatal(e)
		}
	}
	watches, limited := st.savedWatches(t.Context(), start)
	if limited || len(watches) != 1 || watches[0].Hits != 7 || watches[0].Clock != 3 || watches[0].First != start.Unix()+3600 || watches[0].Last != start.Unix()+7200 {
		t.Fatal(watches, limited)
	}
	day := model.DailyArchive{Date: "2026-07-31", Minutes: 800, Watches: watches, Privacy: []model.SavedPrivacy{{Scope: strings.Repeat("x", int(archiveDayBytes))}}}
	raw, e := encodeReport(day)
	if e != nil || len(raw) > int(archiveDayBytes) || !strings.Contains(string(raw), "800") || !strings.Contains(string(raw), "HK") || strings.Contains(string(raw), "Privacy") {
		t.Fatal("oversized optional detail disturbed original report")
	}
}

func TestBackupInventoryLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backups.json")
	uid := uint32(os.Geteuid())
	data := `{"Version":1,"Backups":5,"Compressed":4,"AsOf":1000,"Bytes":32,"OriginalBytes":80}`
	for _, raw := range []string{"", strings.Repeat("x", 513), data + data, strings.Replace(data, "32", "-1", 1), strings.Replace(data, "5", "2", 1), strings.Replace(data, "80", "10", 1), strings.Replace(data, `"Version"`, `"secret":"path","Version"`, 1)} {
		if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if backupInventory(dir, uid) != nil {
			t.Fatal("accepted invalid inventory")
		}
	}
	if e := os.WriteFile(path, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
	if inv := backupInventory(dir, uid); inv == nil || inv.Bytes != 32 || *inv.OriginalBytes != 80 || backupInventory(dir, uid+1) != nil {
		t.Fatal(inv)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if backupInventory(dir, uid) != nil {
		t.Fatal("trusted mutable file")
	}
}
