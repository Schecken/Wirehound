package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/heavy"
	"wirehound/internal/model"
	"wirehound/internal/source"
	"wirehound/internal/testcapture"
)

func TestPrivateEngineAccounting(t *testing.T) {
	dir := os.Getenv("WIREHOUND_PRIVATE_ENGINE")
	if dir == "" {
		t.Skip("requires a local private Suricata bundle")
	}
	s := settings(t)
	st := openTest(t, s)
	defer st.Close()
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	e, err := heavy.Open(dir, s.DataDir, nets, st.LiveAlerts("direct", "lan"))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	raw := []byte(`alert udp any any -> any any (msg:"Passive fixture"; dsize:>0; sid:9900099; rev:2;)`)
	if err = e.Replace(raw); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, err = capture.Read(t.Context(), bytes.NewReader(testcapture.Classic(12)), func(f capture.Frame) error {
		b := make([]byte, 26)
		binary.LittleEndian.PutUint32(b[16:], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(b[20:], uint32(f.Original))
		binary.LittleEndian.PutUint16(b[24:], 26)
		buf.Write(b)
		buf.Write(f.Data)
		buf.Write(make([]byte, (-buf.Len())&7))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := source.Monitor{Inspector: e, Dataset: "direct", Scope: "lan", Interface: "fixture0", Limit: 8192, Reader: loopDevice{buf.Bytes(), cancel}}
	if err = m.Receive(ctx, "", nets, st); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		hits, skipped, drops := e.Stats()
		if hits == 8 && skipped == 0 && drops == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(hits, skipped, drops)
		}
		time.Sleep(25 * time.Millisecond)
	}
	e.Close()
	summary, err := st.Summary(t.Context(), model.Filter{Dataset: "direct"})
	if err != nil || summary.Total != "1728" || len(summary.Alerts) == 0 || len(summary.Alerts) > 8 {
		t.Fatal(summary.Total, len(summary.Alerts), err)
	}
	var hits, groups int
	if err := st.db.QueryRow("SELECT sum(hits),count(*) FROM signature WHERE rule=9900099").Scan(&hits, &groups); err != nil || hits != 8 || groups != 4 || len(summary.Alerts) != groups {
		t.Fatal(hits, groups, err)
	}
	for _, line := range summary.Alerts {
		if !strings.Contains(line.Detail, "2 matches · first") || !strings.Contains(line.Detail, " · last ") {
			t.Fatal(line.Detail)
		}
	}
	target := filepath.Join(t.TempDir(), "backup")
	if err = st.Backup(t.Context(), target, nil); err != nil {
		t.Fatal(err)
	}
	if saved, err := os.ReadFile(filepath.Join(target, "suricata.rules")); err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("missing private rules in backup", err)
	}
}

func TestRepeatedAlertBatches(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	save := st.LiveAlerts("direct", "lan")
	events := make([]heavy.Event, 128)
	for i := range events {
		a := &events[i]
		a.At = time.Unix(1700000000, int64(i/2))
		a.Alert.Src = "192.0.2.1"
		a.Alert.Dst = "192.0.2.2"
		a.Alert.Alert.ID = 42
		a.Alert.Alert.Signature = "same"
	}
	events[32].Alert.Alert.Signature = "different"
	events[127].Alert.Dst = "192.0.2.3"
	for range 2 {
		if err := save(t.Context(), events); err != nil {
			t.Fatal(err)
		}
	}
	var n, total, other, dst int
	var first, last int64
	err := st.db.QueryRow("SELECT count(*),sum(hits),sum(hits*(title='different')),sum(hits*(dst='192.0.2.3')),min(first_ns),max(at) FROM signature").Scan(&n, &total, &other, &dst, &first, &last)
	if err != nil || n != 3 || total != 256 || other != 2 || dst != 2 || first != events[0].At.UnixNano() || last != events[127].At.UnixNano() {
		t.Fatal(err, n, total, other, dst, first, last)
	}
}

func TestAlertStormAndRestart(t *testing.T) {
	s := settings(t)
	st := openTest(t, s)
	defer func() { st.Close() }()
	start := time.Unix(1700000000, 0).Truncate(5 * time.Minute)
	var sample heavy.Event
	sample.Alert.Src = "192.0.2.1"
	sample.Alert.Dst = "192.0.2.8"
	sample.Alert.Protocol = "UDP"
	sample.Alert.Alert.ID = 2200075
	sample.Alert.Alert.Signature = "Invalid checksum"
	port := uint16(49006)
	sample.Alert.DstPort = &port
	batch := make([]heavy.Event, 84)
	for i := range 600 {
		if i == 300 {
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st = openTest(t, s)
		}
		for j := range batch {
			batch[j] = sample
			batch[j].At = start.Add(time.Duration(50399-i*84-j) * time.Second / 420)
		}
		if err := st.LiveAlerts("direct", "lan")(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
	}
	var groups, hits int
	var first, last int64
	read := func() {
		t.Helper()
		if err := st.db.QueryRow("SELECT count(*),sum(hits),min(first_ns),max(at) FROM signature").Scan(&groups, &hits, &first, &last); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if groups != 1 || hits != 50400 || first != start.UnixNano() || last != start.Add(50399*time.Second/420).UnixNano() {
		t.Fatal(groups, hits, first, last)
	}
	t.Logf("%d matches in %d stored group across restart", hits, groups)
	sample.At = start
	for i := range 6 {
		v := sample
		switch i {
		case 0:
			v.At = start.Add(5 * time.Minute)
		case 1:
			v.Alert.Alert.Rev++
		case 2:
			v.Alert.Alert.Severity++
		case 3:
			v.Alert.Verdict.Action = "drop"
		case 4:
			p := uint16(53)
			v.Alert.DstPort = &p
		case 5:
			v.Alert.Protocol = "TCP"
		}
		if err := st.LiveAlerts("direct", "lan")(t.Context(), []heavy.Event{v}); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if groups != 7 || hits != 50406 {
		t.Fatal(groups, hits)
	}
}

// Optional real-time replay through the local PCAP pipe. No network sockets.
func TestPrivateEngineStorm(t *testing.T) {
	dir := os.Getenv("WIREHOUND_PRIVATE_ENGINE")
	if dir == "" || os.Getenv("WIREHOUND_TEST_ALERT_STORM") != "yes" {
		t.Skip("requires a private engine and two minutes")
	}
	s := settings(t)
	st := openTest(t, s)
	defer st.Close()
	engine, err := heavy.Open(dir, s.DataDir, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, st.LiveAlerts("direct", "lan"))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err = engine.Replace([]byte(`alert udp any any -> any any (msg:"Repeat test"; dsize:>0; sid:9900120; rev:1;)`)); err != nil {
		t.Fatal(err)
	}
	frame := testcapture.Classic(1)[40:]
	stamp := time.Unix(1767225600, 0)
	start := time.Now()
	for i := range 600 {
		for j := range 84 {
			engine.Submit(stamp.Add(time.Duration(i*84+j)*time.Second/420), len(frame), frame)
		}
		time.Sleep(time.Until(start.Add(time.Duration(i+1) * 200 * time.Millisecond)))
	}
	elapsed := time.Since(start)
	engine.Close()
	var groups, total int
	if err := st.db.QueryRow("SELECT count(*),coalesce(sum(hits),0) FROM signature WHERE rule=9900120").Scan(&groups, &total); err != nil {
		t.Fatal(err)
	}
	hits, skipped, drops := engine.Stats()
	t.Logf("duration %s · %d groups · %d stored · %d matches · %d skipped · %d lost", elapsed, groups, total, hits, skipped, drops)
	if elapsed >= 126*time.Second || groups != 1 || total != 50400 || hits != total || skipped != 0 || drops != 0 {
		t.Fail()
	}
}
