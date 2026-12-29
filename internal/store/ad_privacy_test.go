package store

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func TestAdWatchRecentInbox(t *testing.T) {
	ctx := t.Context()
	st := openTest(t, settings(t))
	defer st.Close()
	cfg, err := policy.Load("../../contracts/ad-privacy.json")
	if err != nil {
		t.Fatal(err)
	}
	batch := source.Batch{Dataset: "adwatch", Live: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Next: source.Position{Line: 1}}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, client := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.2"} {
		at := base.Add(time.Duration(i+1) * time.Minute)
		batch.Flows = append(batch.Flows, model.Flow{Dataset: batch.Dataset, Source: "v9/test", Epoch: "1", ID: strconv.Itoa(i), Scope: "lan", Start: at, End: at, Received: at, Src: netip.MustParseAddr(client), Dst: netip.MustParseAddr("198.51.100.7"), Basis: "ip", Bytes: 100, Packets: 1, Counter: "delta", Protocol: 6})
	}
	if _, err = st.Commit(ctx, batch); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidence.ndjson")
	const evidence = `{"Kind":"dns","Scope":"lan","Client":"10.0.0.2","Peer":"198.51.100.7","Start":"2026-01-01T00:00:00Z","TTL":600,"Label":"o.isx.unity3d.com","Method":"synthetic client DNS","Confidence":90}`
	if err = os.WriteFile(path, []byte(evidence+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = st.Evidence(ctx, path, batch.Dataset, "lan", false); err != nil {
		t.Fatal(err)
	}
	for _, apply := range []bool{false, true} {
		p, err := st.EvaluateRecent(ctx, batch.Dataset, cfg, apply)
		if err != nil || p.Matches != 2 || p.Findings != 1 || p.Immediate+p.Digests != 0 {
			t.Fatal(p, err)
		}
		s, err := st.AlertInbox(ctx, model.Filter{Dataset: batch.Dataset}, true, false, 0)
		if err != nil || len(s.Deliveries) != 0 {
			t.Fatal(err, s.Deliveries)
		}
		if !apply {
			if len(s.Findings) != 0 {
				t.Fatal("dry run changed inbox")
			}
			continue
		}
		if len(s.Findings) != 1 || !strings.Contains(s.Findings[0].Label, "o.isx.unity3d.com") || !strings.Contains(s.Findings[0].Detail, "10.0.0.2") || !strings.Contains(s.Findings[0].Detail, "2 events") {
			t.Fatal(s.Findings)
		}
	}
	if p, err := st.EvaluateRecent(ctx, batch.Dataset, cfg, true); err != nil || p.Replayed != 2 || p.Findings != 0 {
		t.Fatal(p, err)
	}
}

func TestAdContactHistory(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Date(2026, 2, 1, 12, 0, 30, 0, time.UTC)
	for i, item := range []struct{ scope, addr, domain, service, dir, amount string }{
		{"lan", "192.0.2.1", "o.isx.unity3d.com", "TLS", "upload", "77"},
		{"lan", "192.0.2.1", "o.isx.unity3d.com", "Unity", "download", "123"},
		{"lan", "192.0.2.1", "view.adjust.com", "TLS", "upload", "9"},
		{"lan", "192.0.2.1", "example.org", "Unity", "download", "500"},
		{"lan", "192.0.2.2", "ads.yahoo.com", "Ads", "download", "999"},
		{"guest", "192.0.2.1", "ads.yahoo.com", "Ads", "download", "999"},
	} {
		_, err := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service) VALUES('watch',?,?,?,?,'198.51.100.8',?,?,?,?)", i, now.Add(-time.Minute).UnixNano(), item.scope, item.addr, item.dir, item.amount, item.domain, item.service)
		if err != nil {
			t.Fatal(err)
		}
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "watch"}, Zone: "lan", Focus: "192.0.2.1"}
	r, err := st.Inspector(t.Context(), q, "hour", now)
	if err != nil || r.Usage == nil || r.Usage.Total != "709" || r.AdCheckedBytes != "709" {
		t.Fatal(err, r.Usage)
	}
	a := r.AdContacts
	if a == nil || a.Domains != 2 || a.Total != "209" || a.Upload != "86" || a.Download != "123" || len(a.Top) != 2 || a.Top[0].Provider != "Unity" || a.Top[0].Total != "200" {
		t.Fatal(a)
	}
	if len(a.Providers) != 2 || len(a.Providers[0].Destinations) != 1 || a.Providers[0].Destinations[0] != a.Top[0] ||
		a.Top[0].Upload != "77" || a.Top[0].Download != "123" || a.Top[1].Purpose != "Ad impression measurement" {
		t.Fatal("provider and hostname details diverged")
	}
}

func TestAdContactsBound(t *testing.T) {
	var sites []*siteCount
	for i := 0; i < 12; i++ {
		site := &siteCount{domain: strconv.Itoa(i) + ".doubleclick.net"}
		site.up.SetInt64(int64(i + 1))
		sites = append(sites, site)
	}
	a := adContacts(sites)
	if a.Domains != 12 || len(a.Top) != 8 || a.Total != "78" || a.Top[0].Total != "12" || a.Top[7].Total != "5" {
		t.Fatal(a)
	}
	if a.ProviderCount != 1 || len(a.Providers) != 1 || a.Providers[0].Total != "78" || a.Providers[0].Domains != 12 || len(a.Providers[0].TopDomains) != 3 {
		t.Fatal(a.Providers)
	}
}

func TestAdProviderRollup(t *testing.T) {
	list := policy.AdList{
		"ads.example":   {Provider: "Sample", Category: "Ads"},
		"count.example": {Provider: "Sample", Category: "Analytics"},
	}
	var sites []*siteCount
	add := func(domain string, up, down int64) {
		s := &siteCount{domain: domain}
		s.up.SetInt64(up)
		s.down.SetInt64(down)
		sites = append(sites, s)
	}
	add("news.example", 5, 10)
	for _, name := range []string{"", "Unknown", "Other", "192.0.2.1", "bad..ads.example"} {
		add(name, 0, 55)
	}
	if a, n := contactsFor(sites, list); a != nil || n != "15" {
		t.Fatalf("unexpected named traffic %v, %s", a, n)
	}
	for i := range 9 {
		name := strconv.Itoa(i) + ".other.example"
		list[name] = policy.AdService{Provider: "Other " + strconv.Itoa(i), Category: "Ads"}
		add(name, 10, 10)
	}
	add("A.ADS.EXAMPLE.", 2, 4)
	add("a.ads.example", 3, 2)
	add("count.example", 4, 8)
	a, n := contactsFor(sites, list)
	if a == nil || a.Domains != 11 || n != "218" || a.Total != "203" || a.ProviderCount != 10 || len(a.Providers) != 8 || len(a.Top) != 8 {
		t.Fatalf("invalid provider totals %+v, %s", a, n)
	}
	p := a.Providers[0]
	if p.Provider != "Sample" || p.Domains != 2 || p.Upload != "9" || p.Download != "14" || p.Total != "23" ||
		strings.Join(p.Categories, ",") != "Ads,Analytics" || strings.Join(p.TopDomains, ",") != "count.example,a.ads.example" ||
		a.Top[0].Provider != "Other 0" || a.Providers[1].Provider != "Other 0" || a.Top[0].Upload != "10" {
		t.Fatalf("independent ranking failed %+v", a)
	}
}

func BenchmarkAdContacts(b *testing.B) {
	var sites []*siteCount
	for i := 0; i < 512; i++ {
		suffix := ".example.org"
		if i%10 == 0 {
			suffix = ".doubleclick.net"
		}
		site := &siteCount{domain: strconv.Itoa(i) + suffix}
		site.up.SetInt64(int64(i + 1))
		sites = append(sites, site)
	}
	b.ReportAllocs()
	for b.Loop() {
		adContacts(sites)
	}
}
