package store

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

func exportPacket(v6, refresh bool, seq uint32) []byte {
	var b bytes.Buffer
	put := func(x any) { binary.Write(&b, binary.BigEndian, x) }
	put(uint16(9))
	put(uint16(2))
	put(uint32(60000))
	put(uint32(1767225600 + seq))
	put(seq)
	put(uint32(12))
	a, d := netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("198.51.100.1")
	src, dst := uint16(8), uint16(12)
	if v6 {
		a, d = netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:2::2")
		src, dst = 27, 28
	}
	size := uint16(len(a.AsSlice()))
	if refresh {
		put([]uint16{0, 36, 256, 7, src, size, dst, size, 1, 4, 2, 4, 4, 1, 22, 4, 21, 4})
	}
	put([]uint16{256, 4 + 2*(size*2+17)})
	for range 2 {
		put(a.AsSlice())
		put(d.AsSlice())
		put(uint32(400))
		put(uint32(3))
		put(uint8(17))
		put(uint32(30000))
		put(uint32(60000))
		a, d = d, a
	}
	return b.Bytes()
}
func TestReceiver(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	n := source.NetFlow{Dataset: "live", Scope: "lan", Exporter: "192.0.2.1", SourceID: 12}
	now := time.Unix(1767225600, 0)
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	for i, v6 := range []bool{false, false, false, true} {
		seq := uint32(i)
		if i == 2 {
			seq = 1
		}
		flows, e := n.Decode(exportPacket(v6, i != 0, seq), now.Add(time.Hour))
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			if len(flows) != 0 || n.Stats.Missing != 1 {
				t.Fatal(n.Stats)
			}
			continue
		}
		a, e := st.Commit(ctx, source.Batch{Dataset: "live", Networks: nets, Flows: flows, Next: source.Position{Line: 1}})
		if e != nil || i == 2 && a.Duplicates != 2 {
			t.Fatal(a, e)
		}
	}
	s, e := st.Summary(ctx, model.Filter{Dataset: "live"})
	if e != nil || s.Upload != "800" || s.Download != "800" || n.Stats.Skew == 0 {
		t.Fatal(s, e)
	}
	path := filepath.Join(t.TempDir(), "events")
	load := func(raw string, eve bool) {
		if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := st.Evidence(ctx, path, "live", "lan", eve); e != nil {
			t.Fatal(e)
		}
	}
	load(`{"Kind":"lease","Client":"192.168.1.2","Start":"2026-01-01T00:00:00Z","Stop":"2026-01-01T00:00:01Z","Label":"old","Method":"DHCP"}
{"Kind":"lease","Client":"192.168.1.2","Start":"2026-01-01T00:00:01Z","Stop":"2026-01-01T01:00:00Z","Label":"new","Method":"DHCP"}
{"Kind":"dns","Client":"192.168.1.2","Peer":"198.51.100.1","Start":"2026-01-01T00:00:00Z","TTL":1,"Label":"expired.test","Method":"resolver"}
{"Kind":"service","Peer":"198.51.100.1","Start":"2026-01-01T00:00:00Z","Stop":"2026-01-01T01:00:00Z","Label":"Media","Method":"classifier","Confidence":90}`, false)
	var count int
	if e = st.db.QueryRow("SELECT count(*) FROM contribution WHERE identity='new' AND domain='Unknown' AND service='Media'").Scan(&count); e != nil || count != 2 {
		t.Fatal(count, e)
	}
	load(`<14>eve: {"timestamp":"2026-01-01T00:00:01.002+0000","event_type":"alert","src_ip":"192.0.2.4","dest_ip":"192.0.2.5","alert":{"signature_id":42,"rev":7,"severity":1,"signature":"Synthetic","action":"blocked"},"verdict":{"action":"drop"}}`, true)
	if e = st.db.QueryRow("SELECT count(*) FROM signature WHERE rule=42 AND revision=7 AND action='blocked' AND verdict='drop'").Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
	s, e = st.Summary(ctx, model.Filter{Dataset: "live"})
	if e != nil || s.Total != "1600" {
		t.Fatal(s, e)
	}
}

func TestCompact(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	raw := []byte(fixture(t, "flow.ndjson"))
	path := filepath.Join(t.TempDir(), "flows")
	raw = append(raw, bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("00:00:"), []byte("10:00:")), []byte(`"epoch": "1"`), []byte(`"epoch": "2"`))...)
	os.WriteFile(path, raw, 0600)
	i := source.Importer{Settings: st.settings, Sink: st, Now: time.Now}
	if _, e := i.Run(ctx, path, "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); e != nil {
		t.Fatal(e)
	}
	r, e := st.Compact(ctx, "demo", true)
	if e != nil || r.Rows != 4 {
		t.Fatal(r, e)
	}
	v, e := st.Summary(ctx, model.Filter{Dataset: "demo"})
	if e != nil || v.Total != "11000" || v.Retention == "" {
		t.Fatal(v, e)
	}
	// One series is still detailed and the earlier copy has been compacted.
	snap, err := st.Inspector(ctx, model.LocalQuery{Filter: model.Filter{Dataset: "demo"}}, "day", time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC))
	if err != nil || snap.Pending || snap.Usage.Total != v.Total || snap.Usage.Upload != "3000" || snap.Usage.Download != "8000" {
		t.Fatal("mixed Inspector history", snap, err)
	}
	// The board must use the combined history when a rollup overlaps the
	// selection and retain the exact same total as the detail-only path.
	for _, tc := range []struct {
		from, to *time.Time
		total    int
		summary  bool
	}{
		{nil, nil, 11000, true}, {nil, &r.DetailBefore, 5500, true}, {&r.DetailBefore, nil, 5500, false},
	} {
		filter := model.Filter{Dataset: "demo", From: tc.from, To: tc.to}
		board, err := st.Local(ctx, model.LocalQuery{Filter: filter})
		if err != nil {
			t.Fatal(err)
		}
		total, summary := 0, false
		for _, f := range board.Flows {
			n, e := strconv.Atoi(f.Bytes)
			if e != nil {
				t.Fatal(e)
			}
			total += n
			summary = summary || f.Summary
		}
		if total != tc.total || summary != tc.summary {
			t.Fatal(total, summary, tc)
		}
	}
	before := r.SummaryBefore.Add(-time.Second)
	if _, err := st.Summary(ctx, model.Filter{Dataset: "demo", To: &before}); err != model.ErrExpired {
		t.Fatal(err)
	}
	st.budget = 0
	if st.reserve() == nil {
		t.Fatal("quota check")
	}
	v, e = st.Summary(ctx, model.Filter{Dataset: "demo", Direction: "upload"})
	if e != nil || v.Total != "3000" {
		t.Fatal(v, e)
	}
}
