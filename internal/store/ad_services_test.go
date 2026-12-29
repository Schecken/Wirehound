package store

import (
	"math/big"
	"reflect"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

func newPrivacyScan() *inspectorScan {
	return &inspectorScan{
		inspectorKey: inspectorKey{span: "hour"},
		result:       model.InspectorHistory{Pending: true, Start: time.Unix(0, 0)},
		bins:         make([]group, 1),
		sites:        make(map[[2]string]*siteCount),
		peers:        make(map[string]*group),
	}
}

func TestInspectorOverflowBoundAndWireGuard(t *testing.T) {
	s := newPrivacyScan()
	for i := range 768 {
		s.addUsage(0, 60, "upload", strconv.Itoa(i)+".example", "TLS", "198.51.100.1", big.NewInt(1))
	}
	for i := range 256 {
		s.addUsage(0, 60, "upload", strconv.Itoa(i)+".doubleclick.net", "TLS", "198.51.100.1", big.NewInt(1))
	}
	// A new match exceeds the cap. Previously retained matches can still
	// accumulate bytes, and a checked miss does not require another slot.
	s.addUsage(0, 60, "download", "last.doubleclick.net", "WireGuard", "198.51.100.1", big.NewInt(9))
	s.addUsage(0, 60, "download", "0.DOUBLECLICK.NET.", "Other", "198.51.100.1", big.NewInt(11))
	s.addUsage(0, 60, "upload", "Unknown", "WireGuard", "198.51.100.1", big.NewInt(7))
	huge := new(big.Int).Lsh(big.NewInt(1), 64)
	s.addUsage(0, 60, "upload", "unlisted.example", "WireGuard", "198.51.100.1", huge)
	if len(s.sites) != 512 || len(s.names.extra) != 512 {
		t.Fatal("site or ad detail storage exceeded its bound")
	}
	s.finish(nil)
	r := s.result
	want := func(n int64) string { return new(big.Int).Add(huge, big.NewInt(n)).String() }
	if !r.Limited || r.Usage.Total != want(1051) || r.HostnameBytes != want(1044) ||
		r.AdCheckedBytes != "1035" || r.WireGuardBytes != want(16) || r.WireGuardNamed != want(9) {
		t.Fatalf("usage %s coverage %+v", r.Usage.Total, r.AdCheck)
	}
	if a := r.AdContacts; a == nil || a.Domains != 256 || a.Total != "267" || a.Download != "11" ||
		len(a.Top) != 8 || a.Top[0].Total != "12" || len(a.Providers[0].TopDomains) != 3 {
		t.Fatalf("expected bounded, reconciled rankings, got %+v", a)
	}
}

func TestKnownAdAfterBothCaps(t *testing.T) {
	s := newPrivacyScan()
	add := func(domain, service string, n int64) {
		s.addUsage(0, 60, "upload", domain, service, "198.51.100.1", big.NewInt(n))
	}
	add("A.doubleclick.net.", "Original", 5)
	for i := range 767 {
		add(strconv.Itoa(i)+".example", "HTTPS", 1)
	}
	for i := range 256 {
		add(strconv.Itoa(i)+".doubleclick.net", "HTTPS", 1)
	}
	add("a.doubleclick.net", "New", 5000)
	add("a.doubleclick.net", "Another", 20)
	add("outside.example", "Browser", 40)
	if len(s.names.repeated) != 512 || len(s.names.extra) != extraAdHosts {
		t.Fatal("unexpected retained size")
	}
	s.finish(nil)
	r := s.result
	if r.Usage.Total != "6088" || r.HostnameBytes != r.Usage.Total || r.AdCheckedBytes != r.Usage.Total ||
		r.AdContacts == nil || r.AdContacts.Total != "5281" || r.AdContacts.Top[0].Total != "5025" {
		t.Fatalf("missing or duplicated known domain: %+v", r.AdCheck)
	}
}

func TestInspectorPrivacyOverflow(t *testing.T) {
	s := newPrivacyScan()
	add := func(domain, service, dir string, n int64) {
		s.addUsage(0, 60, dir, domain, service, "198.51.100.1", big.NewInt(n))
	}
	add("A.Ads.Example.", "WireGuard", "upload", 5)
	for i := range 511 {
		add(strconv.Itoa(i)+".example", "TLS", "download", 1)
	}
	// One hostname spans both sides of the pair cutoff with three services.
	add("A.Ads.Example.", "New", "download", 11)
	add("a.ads.example", "TLS", "upload", 7)
	add("A.Ads.Example.", "WireGuard", "download", 3)
	add("b.ads.example", "WireGuard", "upload", 13)
	add("Unknown", "WireGuard", "download", 17)
	add("192.0.2.1", "WireGuard", "upload", 19)
	add("bad..ads.example", "WireGuard", "upload", 23)
	add("Other", "WireGuard ?", "download", 29)
	add("Unknown", "ads.example", "upload", 31)
	s.finish(policy.AdList{"ads.example": {Provider: "Sample", Category: "Ads"}})
	r := s.result
	if r.Pending || !r.Limited || !r.Usage.Partial || r.Usage.Total != "669" || r.Bins[0].Total != "669" ||
		len(r.Usage.Sites) != 11 || r.Usage.Sites[0].Total != "8" || r.Usage.Sites[10].Total != "652" {
		t.Fatalf("site ranking or usage changed: %+v", r.Usage)
	}
	if r.AdCheckedBytes != "529" || r.HostnameBytes != "550" || r.WireGuardBytes != "80" || r.WireGuardNamed != "21" {
		t.Fatalf("checked %s named %s WireGuard %s named %s", r.AdCheckedBytes, r.HostnameBytes, r.WireGuardBytes, r.WireGuardNamed)
	}
	a := r.AdContacts
	if a == nil || a.Domains != 1 || a.Upload != "7" || a.Download != "11" || a.Total != "18" ||
		a.Top[0].Domain != "a.ads.example" || a.Top[0].Total != "18" || a.Providers[0].Total != a.Total {
		t.Fatalf("ad contacts: %+v", a)
	}
}

func TestInspectorAdListReplacementDuringOverflow(t *testing.T) {
	st := &Store{}
	s := newPrivacyScan()
	st.history.entries = []*inspectorScan{{}, s}
	add := func(name string, n int64) {
		s.addUsage(0, 60, "upload", name, "TLS", "198.51.100.1", big.NewInt(n))
	}
	for i := range 768 {
		add(strconv.Itoa(i)+".example", 1)
	}
	add("future.example", 11)
	add("o.isx.unity3d.com", 17)
	st.ReplaceAdList(policy.AdList{
		"0.example":         {Provider: "Custom", Category: "Ads"},
		"767.example":       {Provider: "Custom", Category: "Ads"},
		"future.example":    {Provider: "Custom", Category: "Analytics"},
		"o.isx.unity3d.com": {Provider: "Custom", Category: "Ads"},
	})
	if len(st.history.entries) != 1 || st.history.entries[0] != s || !s.result.Pending ||
		s.result.AdContacts != nil || s.result.AdCheckedBytes != "" || s.result.HostnameBytes != "" || s.result.WireGuardBytes != "" {
		t.Fatal("replacement lost a pending scan or published partial counters")
	}
	add("future.example", 19)
	add("unlisted.example", 23)
	// Reapplying the same list preserves the checked non-match.
	st.ReplaceAdList(st.history.ads)
	s.finish(st.history.ads)
	r := s.result
	// The first 11 bytes have a name but cannot be rechecked on the new list.
	if !r.Limited || r.HostnameBytes != "838" || r.AdCheckedBytes != "827" || r.Usage.Total != "838" ||
		r.WireGuardBytes != "0" || r.WireGuardNamed != "0" || r.AdContacts == nil || r.AdContacts.Domains != 4 ||
		r.AdContacts.ProviderCount != 1 || r.AdContacts.Providers[0].Provider != "Custom" || r.AdContacts.Total != "38" {
		t.Fatalf("replaced list: checked %s named %s contacts %+v", r.AdCheckedBytes, r.HostnameBytes, r.AdContacts)
	}
}

func TestInspectorAppsOnlyOmitsPrivacy(t *testing.T) {
	s := newPrivacyScan()
	s.span = "apps"
	s.addUsage(0, 60, "upload", "o.isx.unity3d.com", "WireGuard", "198.51.100.1", big.NewInt(7))
	s.finish(nil)
	if s.result.Usage.Total != "7" || s.result.AdCheck != (model.AdCheck{}) {
		t.Fatalf("unexpected app-only measurements: %+v", s.result.AdCheck)
	}
}

func TestInspectorWireGuardAndAdListCaches(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface, cfg.History.Rollup = "test0", 1
	st := openTest(t, cfg)
	defer st.Close()
	now := time.Date(2026, 12, 1, 12, 30, 5, 0, time.UTC)
	q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	for i := range 2 {
		stamp := now.Truncate(time.Minute).Add(-time.Duration(i+1) * time.Minute)
		exec("INSERT INTO dashboard_minute VALUES('lab',?,'200','400')", stamp.Unix())
		exec(`WITH RECURSIVE data(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM data WHERE i<399)
 INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service,proto,port)
 SELECT 'lab',?1+i,?2,'lan','192.0.2.1','198.51.100.4',
 CASE WHEN i%2=0 THEN 'upload' ELSE 'download' END,1+i%2,(?1+i)||'.example',
 CASE WHEN i%2=0 THEN 'WireGuard' ELSE 'WireGuard ?' END,'UDP',51820 FROM data`, i*400, stamp.UnixNano())
	}
	read := func(span string) model.InspectorHistory {
		t.Helper()
		for range 20 {
			st.history.next = time.Time{}
			r, err := st.Inspector(t.Context(), q, span, now)
			if err != nil {
				t.Fatal(err)
			}
			if !r.Pending {
				return r
			}
		}
		t.Fatal("unfinished scan")
		return model.InspectorHistory{}
	}
	list := policy.AdList{
		"0.example":   {Provider: "First", Category: "Ads"},
		"799.example": {Provider: "Last", Category: "Analytics"},
	}
	st.ReplaceAdList(list)
	cold := read("hour")
	if !cold.Limited || cold.HostnameBytes != "1200" || cold.AdCheckedBytes != "800" || cold.WireGuardBytes != "400" ||
		cold.WireGuardNamed != "400" || cold.AdContacts == nil || cold.AdContacts.Upload != "0" || cold.AdContacts.Download != "2" {
		t.Fatalf("cold scan %+v", cold.AdCheck)
	}
	last := now.Truncate(time.Minute).Add(-time.Minute)
	var minutes int
	if err := st.reader.QueryRow("SELECT count(*) FROM breakdown WHERE dataset='lab'").Scan(&minutes); err != nil || minutes != 2 ||
		st.history.hour.slots[minuteSlot(last.Unix())] == nil {
		t.Fatal("missing cached minutes", minutes, err)
	}
	st.history.entries = nil
	for _, span := range []string{"hour", "day"} {
		if got := read(span); !reflect.DeepEqual(cold.AdCheck, got.AdCheck) || got.Usage.Total != cold.Usage.Total {
			t.Fatalf("%s cached coverage %+v", span, got.AdCheck)
		}
	}
	st.ReplaceAdList(nil)
	if got := read("hour"); got.AdContacts != nil || got.AdCheckedBytes != "800" || got.WireGuardNamed != "400" {
		t.Fatalf("stale completed result after list change %+v", got.AdCheck)
	}
}
