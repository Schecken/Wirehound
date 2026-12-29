package store

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func TestWireGuardGatewayPrivacy(t *testing.T) {
	ctx := t.Context()
	cfg := settings(t)
	cfg.MonitorInterface, cfg.ReceiverDataset = "test0", "gateway"
	st := openTest(t, cfg)
	defer st.Close()
	st.ReplaceAdList(policy.AdList{"ads.example": {Provider: "Sample", Category: "Ads"}})
	now := time.Date(2026, 12, 8, 12, 30, 0, 0, time.UTC)
	local, remote := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.9")
	const mac = "02:00:00:00:12:34"
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "gateway", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	add := func(port uint16, down bool, proto uint8, n uint64, service, name, role string) {
		at := now.Add(-10 * time.Second)
		f := model.Flow{Version: 1, Kind: "flow", Scope: "lan", Dataset: b.Dataset, Source: "interface/test0", Epoch: "test", Generation: "one", ID: strconv.Itoa(1 + len(b.Flows)),
			Start: at, End: at, Received: at, Src: local, Dst: remote, DstPort: &port, Protocol: proto, Counter: "delta", Final: true, Basis: "ip", Bytes: n, Packets: 1}
		if down {
			f.Src, f.Dst = remote, local
			f.DstPort = nil
			f.SrcPort = &port
		}
		l := passive.Labels{MAC: mac, Name: "Unrelated client label", Domain: name, Service: service, WireGuardRole: role}
		if name != "" {
			l.Reason = "DNS answer"
		}
		b.Flows = append(b.Flows, f)
		b.Labels = append(b.Labels, l)
	}
	// The very same name is a tunnel peer on UDP and an ordinary site on TCP.
	add(443, true, 17, 800, "WireGuard", "ads.example", "server")
	add(443, false, 17, 100, "WireGuard", "", "server")
	add(443, false, 6, 60, "HTTPS", "ads.example", "")
	add(443, true, 6, 30, "HTTPS", "ads.example", "")
	add(443, true, 17, 10, "QUIC", "", "")
	if _, err := st.Commit(ctx, b); err != nil {
		t.Fatal(err)
	}
	filter := model.Filter{Dataset: b.Dataset}
	s, err := st.RollingSummary(ctx, filter)
	if err != nil || s.Total != "1000" || s.AdCheck.WireGuardBytes != "900" || s.AdCheck.WireGuardNamed != "800" ||
		s.AdCheck.AdCheckedBytes != "90" || s.AdCheck.HostnameBytes != "890" || s.AdCheck.AdContacts == nil ||
		s.AdCheck.AdContacts.Upload != "60" || s.AdCheck.AdContacts.Download != "30" {
		t.Fatalf("wrong site base %+v %v", s.AdCheck, err)
	}
	if top := s.Rankings[3].Rows[0]; top.Name != "ads.example" || top.Total != "890" {
		t.Fatal("changed accounting", top)
	}
	q := model.LocalQuery{Filter: filter, DiagramAt: now, Layout: "wires"}
	snapshot, err := st.Local(ctx, q)
	if err != nil || len(snapshot.WireGuard) != 1 || snapshot.WireGuard[0].Role != "server" {
		t.Fatal("missing live role", snapshot.WireGuard, err)
	}
	if _, err = st.db.Exec("UPDATE contribution SET fingerprint='imported · WireGuard handshake · client'"); err != nil {
		t.Fatal(err)
	}
	st.book.recentRoles = nil // Just after a restart, stored labels cannot supply a live role.
	snapshot, err = st.Local(ctx, q)
	if err != nil || len(snapshot.WireGuard) != 1 || snapshot.WireGuard[0].Role != "" {
		t.Fatal("imported fingerprint supplied a role", snapshot.WireGuard, err)
	}
	id := key("lan", local.String(), mac)
	d := st.book.today.Devices[id]
	if d == nil || d.WireGuardRole != "server" || d.VPN[remote.String()+" · 443"].Role != "server" {
		t.Fatalf("missing stored role %+v", d)
	}
	want := model.SiteTraffic{Bytes: 1000, WireGuard: 900, WireGuardUpload: 100, Named: 90, Upload: 60, UploadNamed: 60, TCP443: 90, TCP443Named: 90, UDP443: 10}
	if !validSiteTraffic(d) || *d.SiteTraffic != want || d.Resolved != 890 || d.Ads["Sample · Ads"] != 90 || d.AdUploads["Sample · Ads"] != 60 {
		t.Fatalf("incorrect daily result %+v", d)
	}
	day, ok := providerDay(st.book.today, d, false)
	if !ok || day.Total != 100 || day.Named != 90 || len(day.Providers) != 1 || day.Providers[0].Total != 90 {
		t.Fatalf("provider history %+v", day)
	}
	if listed, named := trackerVolume(st.book.today); listed != 90 || named != 90 {
		t.Fatal("day summary counts a peer", listed, named)
	}
	st.checkpointBook(ctx)
	saved := readDay(ctx, st.reader, b.Dataset, st.book.today.Day)
	if saved == nil || saved.Devices[id].WireGuardRole != "server" || *saved.Devices[id].SiteTraffic != want {
		t.Fatal("lost role at restart")
	}
	copy := copyDaily(saved)
	copy.Devices[id].SiteTraffic.Named++
	if *saved.Devices[id].SiteTraffic != want {
		t.Fatal("shared snapshot")
	}
}

func TestWireGuardRoleAndSampleContinuity(t *testing.T) {
	var b dailyBook
	a := activityDelta{at: 1800000000, scope: "lan", mac: "device", ip: "192.0.2.2", peer: "198.51.100.1", app: "WireGuard", proto: "UDP", port: 31001, size: 60, domain: "peer.example"}
	id := key(a.scope, a.ip, a.mac)
	add := func(role string) *model.DailyDevice {
		a.wireGuardRole = role
		b.observe([]activityDelta{a}, nil, "lab", false)
		return b.today.Devices[id]
	}
	d := add("")
	if d.WireGuardRole != "" || siteNamed(d) != 0 {
		t.Fatal("a named peer is not a site or a role")
	}
	if _, ok := providerDay(b.today, d, false); ok {
		t.Fatal("tunnel-only days cannot be clean comparisons")
	}
	// Existing visibility may predate the new per-transport sample.
	d.SiteTraffic = nil
	d = add("client")
	if d.WireGuardRole != "client" || d.SiteTraffic.Bytes != 60 || d.Visibility.Bytes != 120 || !validSiteTraffic(d) {
		t.Fatal("crossed sample boundaries", d.SiteTraffic)
	}
	add("arbitrary")
	if d.WireGuardRole != "client" {
		t.Fatal("invalid role affected report")
	}
	a.port++
	add("server")
	if d.WireGuardRole != "mixed" || d.VPN["198.51.100.1 · 31001"].Role != "client" || d.VPN["198.51.100.1 · 31002"].Role != "server" {
		t.Fatal("lost independent roles")
	}
	for _, raw := range []string{`{}`, `{"Bytes":60,"WireGuard":1}`, `{"Bytes":-1}`} {
		var s model.SiteTraffic
		if err := json.Unmarshal([]byte(raw), &s); err != nil || s.Bytes != 0 {
			t.Fatal("partial intersections interpreted as zero", raw)
		}
	}
	for _, bad := range []model.SiteTraffic{{Bytes: 1, Named: 1}, {Bytes: 1, WireGuard: 1, WireGuardUpload: 1}, {Bytes: 1, WireGuard: 1, UDP443: 1}, {Bytes: 1, WireGuard: 2}, {Bytes: 1, UploadNamed: 1}} {
		d.SiteTraffic = &bad
		if validSiteTraffic(d) {
			t.Fatalf("invalid sample %+v", bad)
		}
	}
}

func TestVPNPeerDoesNotTriggerAdMinutes(t *testing.T) {
	rules := policy.EndpointRules{Watch: map[string]bool{"ads.example": true}, AdMinutes: 1}
	w := flowWriter{watchLabels: &passive.Labels{Service: "WireGuard"}, endpoint: contactBatch{rules: &rules, ads: policy.AdList{"ads.example": {Provider: "Test", Category: "Ads"}}}}
	w.watchLabels.PeerWatch = "ads.example"
	w.watchLabels.Country = "HK"
	w.countries = map[string]bool{"HK": true}
	w.mutes = map[model.CountryMute]bool{{Code: "HK", Target: "ads.example"}: true}
	w.matches = map[string]*countryEvent{}
	w.watchPeer(model.Flow{Src: netip.MustParseAddr("192.0.2.3"), End: time.Unix(500, 0)}, "198.51.100.2", "upload", "UDP", nil)
	if len(w.endpoint.contacts) != 0 || len(w.endpoint.alerts) != 1 || len(w.matches) != 0 {
		t.Fatal("must keep the explicit watch, exclude VPN from ad activity")
	}
}

func TestVPNPeerLegacyProviderReport(t *testing.T) {
	day := privacyFixture(86400)
	d := day.Devices["one"]
	d.VPN["peer"] = &model.VPNActivity{Down: 600}
	d.ProviderHistory = []int{0, 0, 0}
	for _, v := range []*model.Visibility{
		nil,
		{Bytes: 1200, Named: 800, WireGuard: 600, WireGuardNamed: 600, Upload: 400, UploadNamed: 200},
		{Bytes: 600, Named: 600, WireGuard: 600, WireGuardNamed: 600},
	} {
		d.Visibility = v
		history := providerHistory(day, day.Day+86400, "one", d.Identity, 7)
		shown, ok := providerDay(day, d, false)
		if !ok || !shown.Limited || shown.Comparable || shown.Total != 1200 || shown.Named != 800 || len(shown.Providers) != 2 || len(history) == 0 || history[0] != -1 {
			t.Fatal("legacy matches require the original counts and no baseline", shown, history)
		}
		if listed, named := trackerVolume(day); listed != 430 || named != 0 {
			t.Fatal("wrong legacy chart", listed, named)
		}
	}
	d.Visibility = &model.Visibility{Bytes: 1200, Named: 800, WireGuard: 300, Upload: 400, UploadNamed: 400}
	if shown, ok := providerDay(day, d, false); !ok || !shown.Comparable || shown.Named != 800 || shown.Total != 900 {
		t.Fatal("unnamed peers cannot have contributed to old matches", shown)
	}
	d.Visibility = &model.Visibility{Bytes: 100, Named: 50, Upload: 50, UploadNamed: 50}
	d.SiteTraffic = &model.SiteTraffic{Bytes: 90, Named: 50, Upload: 40, UploadNamed: 40}
	if validSiteTraffic(d) {
		t.Fatal("reported named downloads outside measured downloads")
	}
}

func TestWireGuardLiveRoleScopes(t *testing.T) {
	b := dailyBook{}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}, DiagramAt: time.Unix(800, 0)}
	a := activityDelta{scope: "lan", ip: "192.0.2.4", peer: "198.51.100.7", mac: "02:00:00:00:00:19", port: 55001, wireGuardRole: "client", at: 741}
	b.observeTunnel("lab", a)
	out := model.LocalSnapshot{WireGuard: []model.Tunnel{{Scope: a.scope, Local: a.ip, Address: a.peer, Port: a.port, LastSeen: q.DiagramAt}}}
	check := func(want string) {
		t.Helper()
		out.WireGuard[0].Role = ""
		b.annotateTunnels(q, &out)
		if got := out.WireGuard[0].Role; got != want {
			t.Fatal(got, want)
		}
	}
	check("") // The corresponding host is not on this page.
	out.Hosts = []model.LocalHost{{Scope: a.scope, Address: a.ip, MAC: a.mac}}
	check("client")
	out.Hosts[0].MixedHardware = true
	check("")
	out.Hosts[0].MixedHardware = false
	out.Hosts[0].MAC = "02:00:00:00:00:20"
	check("")
	out.Hosts[0].MAC = a.mac
	q.Dataset = "unrelated"
	check("")
	q.Dataset = "lab"
	a.wireGuardRole = "server"
	a.at = 790
	b.observeTunnel("lab", a)
	check("mixed")
	q.DiagramAt = time.Unix(801, 0)
	check("server")
	q.DiagramAt = time.Unix(850, 0)
	check("")
}
