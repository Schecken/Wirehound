package store

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

// A single synthetic BPF read exercises the same monitor, accounting and
// daily storage path as a direct capture without opening a live interface.
type adSampleReader struct {
	block []byte
	stop  context.CancelFunc
}

func (r adSampleReader) ReadBlock() ([]byte, uint32, error) { r.stop(); return r.block, 0, nil }
func (r adSampleReader) Close() error                       { return nil }

func adSamplePacket(payload string, down bool) []byte {
	size := 14 + 20 + 20 + len(payload)
	b := make([]byte, (26+size+7)&^7)
	binary.LittleEndian.PutUint32(b[16:], uint32(size))
	binary.LittleEndian.PutUint32(b[20:], uint32(size))
	binary.LittleEndian.PutUint16(b[24:], 26)
	ether := b[26:]
	ip, tcp := ether[14:], ether[34:]
	ether[0], ether[5], ether[6], ether[11], ether[12] = 2, 2, 2, 1, 8
	ip[0], ip[8], ip[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(ip[2:], uint16(size-14))
	copy(ip[12:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
	tcp[0], tcp[3], tcp[12], tcp[13] = 123, 80, 0x50, 0x18
	if down {
		for i := 0; i < 4; i++ {
			ip[12+i], ip[16+i] = ip[16+i], ip[12+i]
		}
		ether[5], ether[11] = ether[11], ether[5]
		tcp[0], tcp[1], tcp[2], tcp[3] = tcp[2], tcp[3], tcp[0], tcp[1]
	}
	copy(tcp[20:], payload)
	return b
}

func TestAdDestinationMonitor(t *testing.T) {
	const host = "o.isx.unity3d.com"
	const request = "GET /sample-only?lat=12.34567&lon=-8.76543&gaid=00000000-0000-4000-8000-000000000001 HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	const other = "GET / HTTP/1.1\r\nHost: ms.applovin.com\r\n\r\n"
	for _, tc := range []struct {
		name                  string
		enabled, change, trim bool
		want                  []string
	}{
		{name: "disabled"},
		{name: "enabled", enabled: true, want: []string{"Coordinates", "Advertising ID"}},
		{name: "different host on same socket", enabled: true, change: true},
		{name: "shared connection with checks off", change: true},
		{name: "short capture", enabled: true, trim: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := settings(t)
			cfg.MonitorInterface, cfg.ReceiverDataset = "test0", "lab"
			st := openTest(t, cfg)
			defer func() { st.Close() }()
			if st.CheckAdFields(host) {
				t.Fatal("field checks enabled by default")
			}
			st.SetEndpoints(policy.EndpointRules{AdFields: tc.enabled, Watch: map[string]bool{host: true}})
			st.ReplaceAdList(policy.AdList{"custom.example": {Provider: "Personal", Category: "Ads"}})
			if st.CheckAdFields(host) != tc.enabled || st.CheckAdFields("custom.example") || st.CheckAdFields(host+".example.org") {
				t.Fatal("unexpected catalogue gate")
			}
			block := adSamplePacket(request, false)
			if tc.trim {
				binary.LittleEndian.PutUint32(block[20:], binary.LittleEndian.Uint32(block[20:])+1)
			}
			up := uint64(40 + len(request))
			if tc.change {
				block = append(block, adSamplePacket(other, false)...)
				up += uint64(40 + len(other))
			}
			// Refresh the label with an ACK. Incoming data never supplies
			// field evidence, even if it resembles a request.
			block = append(block, adSamplePacket("", false)...)
			up += 40
			block = append(block, adSamplePacket(request, true)...)
			down := uint64(40 + len(request))
			run, cancel := context.WithCancel(ctx)
			defer cancel()
			m := source.Monitor{Dataset: "lab", Interface: "test0", Scope: "lan", Limit: 32,
				CheckAdFields: st.CheckAdFields, Reader: adSampleReader{block, cancel}}
			if err := m.Receive(run, "", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, st); err != nil {
				t.Fatal(err)
			}
			if st.book.today == nil {
				t.Fatal("no report after synthetic capture")
			}
			at := time.Unix(st.book.today.First, 0)
			check := func() {
				t.Helper()
				p, err := st.Pulse(ctx, "lab", at, false)
				if err != nil || p.Today == nil || len(p.Today.Devices) != 1 {
					t.Fatalf("expected one device in report, err=%v", err)
				}
				for _, d := range p.Today.Devices {
					if len(d.AdDestinations) != 1 || d.Up != up || d.Down != down || !validAdDestinations(d, p.Today.Day) {
						t.Fatalf("provider detail did not reconcile, records %d bytes %d/%d", len(d.AdDestinations), d.Up, d.Down)
					}
					detail := d.AdDestinations[0]
					if tc.change {
						// Only the separate incoming direction is attributable.
						if detail.Domain != "ms.applovin.com" || len(detail.Fields) != 0 || detail.Up != 0 ||
							detail.Down != down || d.Resolved != down || len(d.Ads) != 1 {
							t.Fatal("credited mixed HTTP bytes to a single host")
						}
						continue
					}
					if detail.Domain != host || detail.Method != "HTTP Host" || !slices.Equal(detail.Fields, tc.want) ||
						detail.Up != up || detail.Down != down || d.Ads[detail.Provider+" · Ads"] != up+down {
						t.Fatal("unexpected hostname, fields, direction or double counting")
					}
					if len(detail.Fields) > 0 {
						detail.Fields[0] = "client mutation"
					}
				}
				encoded, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				assertAdRedaction(t, encoded)
			}
			check()
			check()
			st.checkpointBook(ctx)
			var hits int
			if err := st.reader.QueryRow("SELECT count(*) FROM signature WHERE rule=9900031").Scan(&hits); err != nil || tc.change && hits != 0 || !tc.change && hits != 1 {
				t.Fatal("privacy detail changed endpoint watch evaluation", hits, err)
			}
			var compressed []byte
			if err := st.reader.QueryRow("SELECT body FROM device_day WHERE dataset='lab'").Scan(&compressed); err != nil {
				t.Fatal(err)
			}
			z, err := zlib.NewReader(bytes.NewReader(compressed))
			if err != nil {
				t.Fatal(err)
			}
			payload, err := io.ReadAll(io.LimitReader(z, 2<<20))
			z.Close()
			if err != nil || len(payload) == 0 || len(payload) >= 2<<20 {
				t.Fatal("failed to inspect bounded daily storage", err)
			}
			assertAdRedaction(t, payload)
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "wirehound.db"))
			if err != nil {
				t.Fatal(err)
			}
			assertAdRedaction(t, raw)
			st = openTest(t, cfg)
			check()
			// A live opt-out stops new inspection without deleting history.
			st.SetEndpoints(policy.EndpointRules{})
			if st.CheckAdFields(host) {
				t.Fatal("opt-out ignored")
			}
		})
	}
}

type adSampleDirectory struct{}

func (adSampleDirectory) Enrich(l *passive.Labels, _ netip.Addr, _ string) {
	l.Country = "CN"
	l.Name = "Tablet"
	l.Reason += " configured device"
}

func TestAdMixedHTTPAtCapacity(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface, cfg.ReceiverDataset = "test0", "lab"
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	nets := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab',?,'interface/test0','ip')", networks(nets)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("INSERT INTO live VALUES('lab','lan')"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCountries(ctx, "lab", []string{"CN"}); err != nil {
		t.Fatal(err)
	}
	st.SetEndpoints(policy.EndpointRules{AdFields: true, Watch: map[string]bool{"ms.applovin.com": true}})
	const a = "GET /?lat=12&lon=13 HTTP/1.1\r\nHost: o.isx.unity3d.com\r\n\r\n"
	const b = "GET / HTTP/1.1\r\nHost: ms.applovin.com\r\n\r\n"
	var block []byte
	var up uint64
	for _, payload := range []string{a, b, a, b, "", "", a, b, ""} {
		block = append(block, adSamplePacket(payload, false)...)
		up += uint64(40 + len(payload))
	}
	// A different peer still gets its own slot and correctly attributed fields.
	other := adSamplePacket(a, false)
	other[26+14+19] = 3
	block = append(block, other...)
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	m := source.Monitor{Dataset: "lab", Interface: "test0", Scope: "lan", Limit: 2, Directory: adSampleDirectory{},
		CheckAdFields: st.CheckAdFields, Reader: adSampleReader{block, cancel}}
	if err := m.Receive(run, "", nets, st); err != nil {
		t.Fatal(err)
	}
	var rows, hits, watched int
	if err := st.reader.QueryRow("SELECT count(*),coalesce(sum(hits),0) FROM signature WHERE rule=9900023").Scan(&rows, &hits); err != nil || rows != 2 || hits != 2 {
		t.Fatal("changed country-watch grouping", rows, hits, err)
	}
	if err := st.reader.QueryRow("SELECT count(*) FROM signature WHERE rule=9900031").Scan(&watched); err != nil || watched != 1 {
		t.Fatal("changed endpoint watch", watched, err)
	}
	if st.book.today == nil || len(st.book.today.Devices) != 1 {
		t.Fatal("expected one device")
	}
	const known = uint64(40 + len(a))
	for _, d := range st.book.today.Devices {
		if d.Up != up+known || d.Resolved != known || len(d.AdDestinations) != 1 ||
			d.AdDestinations[0].Up != known || !slices.Equal(d.AdDestinations[0].Fields, []string{"Coordinates"}) {
			t.Fatal("one busy mixed socket consumed queue space or influenced the other peer")
		}
	}
}

func assertAdRedaction(t *testing.T, data []byte) {
	t.Helper()
	for _, marker := range []string{"sample-only?", "12.34567", "8.76543", "00000000-0000-4000-8000-000000000001"} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatal("stored a request marker or field value")
		}
	}
}

func TestAdDestinationsEvidenceAndBounds(t *testing.T) {
	a := activityDelta{at: 1800000000, scope: "lan", ip: "192.0.2.1", domain: "o.isx.unity3d.com", size: 10, proto: "TCP", upload: true, fields: 3}
	var b dailyBook
	for _, why := range []string{"DNS answer", "DNS answer TLS SNI", "EVE hostname", "Recorded evidence", "QUIC SNI", "HTTP Host"} {
		a.reason = why
		b.observe([]activityDelta{a}, nil, "lab", false)
		a.at++
	}
	d := b.today.Devices[key(a.scope, a.ip, "")]
	if !validAdDestinations(d, b.today.Day) || len(d.AdDestinations) != 6 || d.Ads["Unity · Ads"] != 60 {
		t.Fatal("inconsistent method breakdown")
	}
	for _, v := range d.AdDestinations {
		if (len(v.Fields) != 0) != (v.Method == "HTTP Host") {
			t.Fatal("field evidence leaked between methods")
		}
	}
	a.fields, a.reason = 0, "TLS SNI"
	for i := range 40 {
		a.domain = fmt.Sprintf("host-%d.doubleclick.net", i)
		b.observe([]activityDelta{a}, nil, "lab", false)
	}
	if len(d.AdDestinations) != maxAdDestinations || d.Ads["Google · Ads"] != 400 || d.Up != 460 || d.Resolved != 460 {
		t.Fatal("detail cap changed the full sample")
	}
	a.domain, a.reason, a.fields = "ms.applovin.com", "HTTP Host", 2
	b.observe([]activityDelta{a}, nil, "lab", false)
	if len(d.AdDestinations) != maxAdDestinations || !validAdDestinations(d, b.today.Day) || d.Up != 470 {
		t.Fatal("a late field observation broke the cap")
	}
	var withFields int
	for _, item := range d.AdDestinations {
		if len(item.Fields) > 0 {
			withFields++
		}
	}
	if withFields != 2 {
		t.Fatal("failed to prioritise field evidence")
	}
	legacy := copyDaily(b.today).Devices[key(a.scope, a.ip, "")]
	legacy.AdUploads = nil
	legacy.Up = 1
	if validAdDestinations(legacy, b.today.Day) {
		t.Fatal("destination detail exceeded all upstream bytes")
	}
	for _, mutate := range []func(*model.AdDestination){
		func(v *model.AdDestination) { v.Up = ^uint64(0) },
		func(v *model.AdDestination) { v.Last = b.today.Day + 86400 },
		func(v *model.AdDestination) { v.Domain = "https://example.com/" },
		func(v *model.AdDestination) { v.Fields = []string{"Advertising ID"} },
		func(v *model.AdDestination) { v.Fields = []string{"unrecognised field"} },
		func(v *model.AdDestination) { v.Service = strings.Repeat("a", 97) },
	} {
		copy := copyDaily(b.today).Devices[key(a.scope, a.ip, "")]
		mutate(&copy.AdDestinations[0])
		if validAdDestinations(copy, b.today.Day) {
			t.Fatal("accepted invalid stored data")
		}
	}
}

func TestAdMixedHTTPWithImportedDNS(t *testing.T) {
	ctx := t.Context()
	cfg := settings(t)
	cfg.MonitorInterface, cfg.ReceiverDataset = "test0", "lab"
	st := openTest(t, cfg)
	defer st.Close()
	st.SetEndpoints(policy.EndpointRules{AdFields: true})
	const host = "ms.applovin.com"
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	src, dst := netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("198.51.100.8")
	if _, err := st.db.Exec("INSERT INTO evidence VALUES('lab','dns','lan',?,?,?,?,?,'test',90)",
		src.String(), dst.String(), at.Add(-time.Minute).UnixNano(), at.Add(time.Minute).UnixNano(), host); err != nil {
		t.Fatal(err)
	}
	f := model.Flow{Dataset: "lab", Source: "interface/test0", Epoch: "1", ID: "shared", Scope: "lan", Start: at, End: at,
		Received: at, Src: src, Dst: dst, Basis: "ip", Bytes: 300, Packets: 2, Counter: "delta", Protocol: 6}
	b := source.Batch{Dataset: "lab", Live: true, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Next: source.Position{Line: 1}, Flows: []model.Flow{f},
		Labels: []passive.Labels{{Domain: host, Reason: "HTTP Host", MixedHTTP: true, AdFields: 3}}}
	if result, err := st.Commit(ctx, b); err != nil || result.Accepted != 1 {
		t.Fatal(result, err)
	}
	var saved string
	if err := st.reader.QueryRow("SELECT domain FROM contribution WHERE dataset='lab' AND obs='shared'").Scan(&saved); err != nil || saved != host {
		t.Fatal("imported ledger precedence changed", err)
	}
	p, err := st.Pulse(ctx, "lab", at, false)
	if err != nil || p.Today == nil || len(p.Today.Devices) != 1 {
		t.Fatal("missing mixed observation", err)
	}
	for _, d := range p.Today.Devices {
		if d.Up != 300 || d.Resolved != 0 || len(d.Ads) != 0 || len(d.AdDestinations) != 0 ||
			d.NameCoverage == nil || d.NameCoverage.OtherTCP != 300 {
			t.Fatal("imported address hint was treated as a single host for mixed HTTP")
		}
	}
}

func TestAdDestinationCompaction(t *testing.T) {
	// Exercise storage pressure with varied but valid synthetic subdomains.
	random := rand.New(rand.NewPCG(13, 37))
	var b dailyBook
	for i := 1; i <= 64; i++ {
		for range maxAdDestinations {
			var name strings.Builder
			for range 4 {
				for range 58 {
					name.WriteByte("abcdefghijklmnopqrstuvwxyz0123456789"[random.IntN(36)])
				}
				name.WriteByte('.')
			}
			name.WriteString("doubleclick.net")
			b.observe([]activityDelta{{at: 1800000000, scope: "lan", ip: fmt.Sprintf("192.0.2.%d", i),
				domain: name.String(), reason: "TLS SNI", upload: true, size: 10}}, nil, "lab", false)
		}
	}
	copy := copyDaily(b.today)
	data := compactDaily(copy)
	if len(data) == 0 || len(data) > 131072 || copy.Partial || len(copy.Devices) != 64 {
		t.Fatal("optional detail displaced required traffic summaries")
	}
	for k, d := range copy.Devices {
		if len(d.AdDestinations) != 0 || len(b.today.Devices[k].AdDestinations) != maxAdDestinations ||
			d.Ads["Google · Ads"] != 160 || d.AdUploads["Google · Ads"] != 160 || d.Up != 160 ||
			d.NameCoverage == nil || d.NameCoverage.Observed != 160 {
			t.Fatal("compaction changed provider totals, direction, coverage or the live snapshot")
		}
	}
}

func TestAdFieldContract(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/openapi.json")
	var contract struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					MaxItems int
					Items    struct{ Enum []string }
				}
			}
		}
	}
	if err != nil || json.Unmarshal(raw, &contract) != nil {
		t.Fatal("cannot read the public API contract")
	}
	f := contract.Components.Schemas["AdDestination"].Properties["Fields"]
	if !slices.Equal(f.Items.Enum, fieldTypes) || f.MaxItems != len(fieldTypes) {
		t.Fatal("field names or limits drifted from the public contract")
	}
}
