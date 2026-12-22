package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
	"wirehound/internal/store"
	"wirehound/internal/testcapture"
)

func TestLocalNetwork(t *testing.T) {
	s, e := config.Load(config.Options{DataDir: filepath.Join(t.TempDir(), "data"), Profile: "heavy"})
	if e != nil {
		t.Fatal(e)
	}
	s.ReceiverDataset = "lab"
	st, e := store.Open(t.Context(), s)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	b := source.Batch{Dataset: "lab", Next: source.Position{Line: 1}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	add := func(src, dst string, srcPort, dstPort uint16, scope string, label passive.Labels) {
		i := len(b.Flows)
		at := now.Add(-time.Duration(i) * time.Millisecond)
		b.Flows = append(b.Flows, model.Flow{Kind: "flow", Version: 1, Scope: scope, Dataset: b.Dataset, Source: "fixture", Epoch: "one", Generation: "one", ID: strconv.Itoa(i), Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Protocol: 17, SrcPort: &srcPort, DstPort: &dstPort, Counter: "delta", Final: true, Basis: "ip", Bytes: 120, Packets: 1, Start: at, End: at, Received: at})
		b.Labels = append(b.Labels, label)
	}
	const pc = "192.0.2.2"
	const other = "192.0.2.3"
	const external = "198.51.100.4"
	add(pc, external, 53000, 51820, "lan", passive.Labels{Name: "studio-laptop", Reason: "DHCP · self-reported"})
	add(external, pc, 51820, 53000, "lan", passive.Labels{Domain: "early.example"})
	add(pc, other, 53001, 443, "lan", passive.Labels{})
	add(external, "203.0.113.4", 111, 222, "lan", passive.Labels{})
	add(pc, external, 443, 443, "guest", passive.Labels{Category: "phone", Service: "streaming"})
	for i := 0; i < 70; i++ {
		add("192.0.2."+strconv.Itoa(10+i), external, 1000, 443, "wifi", passive.Labels{})
	}
	if _, e = st.Commit(t.Context(), b); e != nil {
		t.Fatal(e)
	}
	h, code := New(host, s, st, func() time.Time { return now })
	const path = "/api/v1/local?dataset=lab"
	if w := request(h, path, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	c := login(h, code, origin).Result().Cookies()[0]
	const history = "/api/v1/inspector?dataset=lab&span=hour"
	if w := request(h, path+"&network=guest", c); w.Code != 400 {
		t.Fatal("unconfigured guest network", w.Code)
	}
	// Reclassify saved observations by address without changing their scope.
	srvNet := h.(*server)
	for _, span := range []string{"hour", "day", "week", "month"} {
		base := "/api/v1/inspector?dataset=lab&span=" + span
		preview := request(h, base+"&closed=latest&summary=1", c)
		edge := preview.Header().Get("X-Wirehound-Closed")
		if preview.Code != 200 || edge == "" {
			t.Fatal(span, preview.Code, preview.Body)
		}
		detail := request(h, base+"&closed="+edge, c)
		if (detail.Code != 200 && detail.Code != 202) || detail.Header().Get("X-Wirehound-Closed") != edge {
			t.Fatal(span, detail.Code, detail.Body)
		}
	}
	for _, bad := range []string{"0", "latest&closed=latest", "-1", "oops", "99999999999999"} {
		if w := request(h, history+"&closed="+bad, c); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	srvNet.settings.GuestPrefix = netip.MustParsePrefix("192.0.2.64/26")
	for _, bad := range []string{"network=wifi", "network=guest&network=main", "network="} {
		if w := request(h, path+"&"+bad, c); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	for _, test := range []struct {
		network, total   string
		count, transfers int
	}{{"guest", "1920", 16, 16}, {"main", "6720", 56, 57}, {"guest", "1920", 16, 16}} {
		suffix := "&network=" + test.network
		var result model.LocalSnapshot
		w := request(h, path+"&layout=services&profile=1"+suffix, c)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Flows) != min(50, test.count) || result.Profile.Records != test.count {
			t.Fatal(test, w.Code, len(result.Flows), result.Profile)
		}
		// An exact peer search must not leak observations from the other network.
		trace, err := st.Investigation(t.Context(), model.Filter{Dataset: "lab", Search: external, Network: test.network, GuestPrefix: srvNet.settings.GuestPrefix})
		if err != nil || len(trace.Activity) != test.transfers {
			t.Fatal(test, err, len(trace.Activity))
		}
		for _, row := range trace.Activity {
			ip, err := netip.ParseAddr(strings.Fields(row.Label)[0])
			if err != nil || srvNet.settings.GuestPrefix.Contains(ip) != (test.network == "guest") {
				t.Fatal(row)
			}
		}
		w = request(h, history+suffix, c)
		for attempt := 0; w.Code == 202 && attempt < 10; attempt++ {
			time.Sleep(20 * time.Millisecond)
			w = request(h, history+suffix, c)
		}
		var interval model.InspectorHistory
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &interval) != nil || interval.Usage == nil || interval.Usage.Total != test.total {
			t.Fatal(test, w.Code, w.Body)
		}
	}
	srvNet.settings.GuestPrefix = netip.Prefix{}
	for _, bad := range []string{"&summary=1&focus=" + pc + "&zone=lan", "&summary=1&country=US", "&summary=0", "&zone=lan", "&focus=bad&zone=lan", "&span=month", "&from=2026-01-01T00:00:00Z", "&layout=wires"} {
		if w := request(h, history+bad, c); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	wHistory := request(h, history+"&focus="+pc+"&zone=lan", c)
	var snapshot model.InspectorHistory
	if wHistory.Code != 200 || json.Unmarshal(wHistory.Body.Bytes(), &snapshot) != nil || snapshot.Usage.Total != "120" || snapshot.Usage.Download != "120" {
		t.Fatal(wHistory.Code, wHistory.Body)
	}
	get := func(query string) model.LocalSnapshot {
		t.Helper()
		w := request(h, path+query, c)
		var out model.LocalSnapshot
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return out
	}
	for _, q := range []string{"&layout=bad", "&layout=wires&layout=devices", "&focus=bad&zone=lan", "&peer=" + pc, "&focus=" + pc, "&hosts=-1", "&peers=100001", "&flows=0&flows=1", "&bogus=1", "&profile=0", "&profile=1&profile=1"} {
		if w := request(h, path+q, c); w.Code != 400 {
			t.Fatal(q, w.Code)
		}
	}
	if get("&layout=wires").Profile != nil {
		t.Fatal("profile should be opt-in")
	}
	a := get("&layout=services&profile=1").Profile
	bProfile := get("&layout=services&profile=1&flows=50").Profile
	if a == nil || !reflect.DeepEqual(a, bProfile) || a.Records != 72 || a.Seconds != 60 || a.Tracks["Other web ports"].Upload[59] != "8520" || a.Tracks["Other"].Download[59] != "120" {
		t.Fatal(a)
	}
	filtered := get("&profile=1&domain=early.example").Profile
	if filtered.Records != 1 || filtered.Tracks["Other"].Packets != "1" {
		t.Fatal(filtered)
	}
	services := get("&layout=services&flows=50")
	if services.Usage == nil || services.Usage.Total != "8760" || services.Usage.Upload != "8640" || services.Usage.Download != "120" || len(services.Flows) != 23 || len(services.Usage.Sites) != 3 || services.Usage.Sites[2].Domain != "early.example" {
		t.Fatal(services.Usage, len(services.Flows))
	}
	devices := get("&layout=devices&scope=lan")
	if devices.Hosts[0].Usage.Total != "240" || devices.Hosts[1].Usage != nil {
		t.Fatal(devices.Hosts)
	}
	if get("&layout=services&focus="+pc+"&zone=lan").Usage.Total != "240" {
		t.Fatal("cross-scope attribution")
	}
	all := get("")
	if len(all.Hosts) != 64 || len(all.Flows) != 50 || len(all.Peers) != 64 || !all.MoreHosts || !all.MorePeers || !all.MoreFlows {
		t.Fatal(len(all.Hosts), len(all.Peers), len(all.Flows))
	}
	end := get("&hosts=64&peers=64&flows=50")
	if len(end.Hosts) != 9 || len(end.Peers) != 9 || len(end.Flows) != 24 || end.MoreHosts || end.MorePeers || end.MoreFlows {
		t.Fatal(len(end.Hosts), len(end.Peers), len(end.Flows))
	}
	tree := get("&scope=lan&layout=wires")
	for _, selection := range []string{"&focus=" + other + "&zone=lan", "&focus=" + pc + "&zone=lan&peer=" + other} {
		focused := get("&scope=lan&layout=wires" + selection)
		page := get("&scope=lan&layout=flows" + selection)
		if !reflect.DeepEqual(page.Flows, focused.Flows) || len(page.Hosts) > 0 || len(page.Peers) > 0 || page.Usage != nil {
			t.Fatal("flow-only query changed scope or calculated unrelated panels")
		}
		if !reflect.DeepEqual(focused.Peers, tree.Peers) || !reflect.DeepEqual(focused.Hosts, tree.Hosts) || len(focused.Flows) != 1 || focused.Flows[0].To != other {
			t.Fatal("selection changed topology or returned unrelated flows")
		}
	}
	lan := get("&scope=lan")
	if len(lan.Hosts) != 2 || lan.Hosts[0].Icon != "laptop" || lan.Hosts[1].Name != "" || !lan.Hosts[0].Active || len(lan.Flows) != 3 {
		t.Fatal(lan)
	}
	pair := get("&focus=" + pc + "&zone=lan&peer=" + external)
	if pair.Peers[0].ObservedName != "early.example" || pair.Peers[0].Shared {
		t.Fatal("missing pair name")
	}
	if len(pair.Flows) != 2 || pair.Flows[1].From != external || pair.Flows[1].To != pc || *pair.Flows[1].Port != 51820 || pair.Peers[0].Hint == "" || pair.Peers[0].Out == nil || pair.Peers[0].In == nil {
		t.Fatal(pair)
	}
	internal := get("&focus=" + other + "&zone=lan&peer=" + pc)
	if len(internal.Flows) != 1 || internal.Flows[0].From != pc || internal.Peers[0].In == nil || internal.Peers[0].Out != nil || !internal.Peers[0].Internal {
		t.Fatal(internal)
	}
	guest := get("&scope=guest")
	if guest.Peers[0].ObservedName != "" || guest.Hosts[0].Icon != "device" || guest.Peers[0].Hint != "" || guest.Peers[0].In != nil {
		t.Fatal(guest)
	}
	if fixed := get("&scope=lan&to=2026-01-01T01:01:00Z"); fixed.Live || fixed.Hosts[0].Active {
		t.Fatal("animated history")
	}
	now = now.Add(11 * time.Second)
	if get("&scope=lan").Hosts[0].Active {
		t.Fatal("stale activity")
	}
	now = now.Add(time.Minute)
	if expired := get(""); len(expired.Hosts)+len(expired.Flows)+len(expired.Peers) != 0 {
		t.Fatal("outside window")
	}
}

func TestBoardCaptureAccess(t *testing.T) {
	root := t.TempDir()
	s, err := config.Load(config.Options{DataDir: filepath.Join(root, "data")})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f := filepath.Join(root, "samples.pcap")
	if err = os.WriteFile(f, testcapture.Classic(12), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = st.OpenCapture(t.Context(), f, "sample", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"view", "inspect"} {
		s.Role = role
		h, code := New(host, s, st, time.Now)
		c := login(h, code, origin).Result().Cookies()[0]
		w := request(h, "/api/v1/local?dataset=sample&remote=1", c)
		var res model.LocalSnapshot
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || len(res.Flows) != 12 {
			t.Fatal(w.Code, w.Body)
		}
		f := res.Flows[0].Frame
		if role == "inspect" {
			if f == nil || f.Number != 12 || f.Conversation == "" || f.Device == "" {
				t.Fatal(f)
			}
		} else if f != nil {
			t.Fatal("frame link without inspect role")
		}
	}
}

func TestIconSettings(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir()}
	h, code := New(host, s, &fake{}, time.Now)
	c := login(h, code, origin).Result().Cookies()[0]
	srv := h.(*server)
	device := func(scope, ip, mac string) model.LocalHost {
		v := model.LocalHost{Scope: scope, Address: ip, MAC: mac, Icon: "device"}
		srv.applyIcon("lab", &v)
		return v
	}
	const mac = "02:00:00:00:00:01"
	a := device("lan", "192.0.2.2", mac)
	post := func(key, icon, csrf string) int {
		r := httptest.NewRequest("POST", origin+"/api/v1/device-icon", strings.NewReader("key="+key+"&icon="+icon))
		r.AddCookie(c)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Wirehound-CSRF", csrf)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Code
	}
	if post(a.IconKey, "washer", "") != 403 || post("bad", "washer", srv.csrf) != 400 || post(a.IconKey, "not-an-icon", srv.csrf) != 400 {
		t.Fatal("validation")
	}
	srv.settings.Role = "inspect"
	if post(a.IconKey, "washer", srv.csrf) != 403 {
		t.Fatal("role")
	}
	srv.settings.Role = "admin"
	if post(a.IconKey, "washer", srv.csrf) != 204 {
		t.Fatal("save")
	}
	info, err := os.Stat(filepath.Join(s.DataDir, "device-icons.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	h, code = New(host, s, &fake{}, time.Now)
	srv = h.(*server)
	c = login(h, code, origin).Result().Cookies()[0]
	if b := device("lan", "192.0.2.9", mac); !b.Hardware || b.Manual || b.IconKey == a.IconKey || b.LegacyKey != a.LegacyKey || device("guest", a.Address, mac).Manual || !device("lan", a.Address, "").Manual {
		t.Fatal(b)
	}
	guest := device("lan", "192.0.2.9", mac)
	if err := srv.names.save(a.IconKey, "Host"); err != nil {
		t.Fatal(err)
	}
	if err := srv.names.save(guest.IconKey, "Guest"); err != nil {
		t.Fatal(err)
	}
	if device("lan", a.Address, mac).Alias != "Host" || device("lan", guest.Address, mac).Alias != "Guest" {
		t.Fatal("same-MAC devices must have independent names")
	}
	if post(a.IconKey, "auto", srv.csrf) != 204 || device("lan", a.Address, mac).Manual {
		t.Fatal("reset")
	}
	fallback := device("lan", a.Address, "")
	if post(fallback.IconKey, "fridge", srv.csrf) != 204 || !device("lan", a.Address, "").Manual || device("lan", "192.0.2.3", "").Manual {
		t.Fatal("fallback")
	}
}
