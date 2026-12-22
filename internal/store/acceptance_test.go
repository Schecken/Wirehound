package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/source"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../contracts/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func TestCases(t *testing.T) {
	var cases []struct{ ID, Setup, Expect string }
	if err := json.Unmarshal([]byte(fixture(t, "cases.json")), &cases); err != nil || len(cases) != 10 {
		t.Fatal(err)
	}
	raw := fixture(t, "flow.ndjson")
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			t.Log(tc.Setup, tc.Expect)
			s := settings(t)
			st := openTest(t, s)
			defer func() { st.Close() }()
			path := filepath.Join(t.TempDir(), "flows")
			nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
			ctx := t.Context()
			run := func(contents, dataset string) (source.Stats, error) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
				imp := source.Importer{Sink: st, Settings: s, Now: func() time.Time { return time.Unix(0, 0) }}
				return imp.Run(ctx, path, dataset, nets)
			}
			good := func(contents string) source.Stats {
				t.Helper()
				stats, err := run(contents, "demo")
				if err != nil {
					t.Fatal(err)
				}
				return stats
			}
			count := func(query string, want int) {
				t.Helper()
				var n int
				if err := st.db.QueryRow(query).Scan(&n); err != nil || n != want {
					t.Fatalf("%s: %d, want %d: %v", query, n, want, err)
				}
			}
			filter := model.Filter{Dataset: "demo"}
			check := func(up, down string) model.Summary {
				t.Helper()
				v, err := st.Summary(ctx, filter)
				if err != nil || v.Upload != up || v.Download != down {
					t.Fatalf("%+v: %v", v, err)
				}
				return v
			}
			switch tc.ID {
			case "A01":
				first := good(raw)
				if first.Accepted != 4 || first.Duplicates != 1 || first.Provisional != 1 {
					t.Fatal(first)
				}
				if _, err := st.db.Exec("DELETE FROM checkpoint"); err != nil {
					t.Fatal(err)
				}
				if a := good(raw); a.Duplicates != 6 {
					t.Fatal(a)
				}
				if a := good(raw); a != (source.Stats{}) {
					t.Fatal("did not resume", a)
				}
				count("SELECT revision FROM dataset", 1)
				count("SELECT count(*) FROM checkpoint", 1)
				count("SELECT count(*) FROM receipt", 5)
				v := check("1500", "4000")
				var want model.Overview
				if err := json.Unmarshal([]byte(fixture(t, "overview.json")), &want); err != nil || v.Overview != want || v.Devices != 1 || v.UpPackets != "8" || v.DownPackets != "10" {
					t.Fatal(v, err)
				}
			case "A02":
				testResumeAtThirdRow(t)
			case "A03":
				// Abort inside the writer transaction after the receipt but before contribution.
				_, err := st.db.Exec(`CREATE TRIGGER inject BEFORE INSERT ON contribution WHEN NEW.obs='4' AND EXISTS
 (SELECT 1 FROM receipt WHERE obs='4') BEGIN SELECT RAISE(ABORT,'injected'); END`)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = run(raw, "demo"); err == nil || !strings.Contains(err.Error(), "line 5") {
					t.Fatal(err)
				}
				for _, table := range []string{"dataset", "receipt", "series", "contribution", "checkpoint"} {
					count("SELECT count(*) FROM "+table, 0)
				}
				if _, err = st.db.Exec("DROP TRIGGER inject"); err != nil {
					t.Fatal(err)
				}
				st.Close()
				st = openTest(t, s)
				good(raw)
				v := check("1500", "4000")
				if v.Settled != 4 || v.Receipts != 5 {
					t.Fatal(v)
				}
			case "A04":
				good(lines[0])
				if _, err := run(strings.Replace(lines[0], "600", "601", 1), "demo"); err == nil || !strings.Contains(err.Error(), "conflict") {
					t.Fatal(err)
				}
				check("600", "0")
			case "A05":
				good(strings.ReplaceAll(raw, `"zero_origin": true`, `"zero_origin": false`))
				v := check("900", "4000")
				if v.Baselines != 1 || v.Coverage != "partial" {
					t.Fatal(v)
				}
			case "A06", "A09":
				altered := strings.Replace(raw, "600", "18446744073709551616", 1)
				if tc.ID == "A09" {
					altered = strings.Replace(raw, "192.168.1.20", "2001:db8::1", 1)
				}
				if _, err := run(altered, "demo"); err == nil || !strings.Contains(err.Error(), "line 1") {
					t.Fatal(err)
				}
				count("SELECT count(*) FROM dataset", 0)
			case "A07":
				good(raw)
				from, _ := model.Time("2026-01-01T00:00:02Z")
				to, _ := model.Time("2026-01-01T00:00:05Z")
				filter.From = &from
				filter.To = &to
				check("900", "0")
			case "A08":
				good(strings.ReplaceAll(raw, "198.51.100.7", "192.168.1.21"))
				if v := check("0", "0"); v.Internal != "5500" || v.Devices != 2 {
					t.Fatal(v)
				}
			case "A10":
				good(raw)
				if _, err := run(strings.ReplaceAll(raw, "demo", "copy"), "copy"); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"demo", "copy"} {
					filter.Dataset = name
					check("1500", "4000")
				}
			default:
				t.Fatal(tc.ID)
			}
		})
	}
}

func testResumeAtThirdRow(t *testing.T) {
	s := settings(t)
	s.Limits.Records = 2
	st := openTest(t, s)
	_, err := st.db.Exec(`CREATE TRIGGER stop BEFORE INSERT ON receipt WHEN NEW.obs='3' BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	if err != nil {
		t.Fatal(err)
	}
	run := func() (source.Stats, error) {
		imp := source.Importer{Sink: st, Settings: s, Now: time.Now}
		return imp.Run(t.Context(), "../../contracts/flow.ndjson", "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	}
	if _, err = run(); err == nil {
		t.Fatal("fault did not fire")
	}
	var next int
	if err = st.db.QueryRow("SELECT next_line FROM checkpoint").Scan(&next); err != nil || next != 3 {
		t.Fatal(next, err)
	}
	if _, err = st.db.Exec("DROP TRIGGER stop"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = openTest(t, s)
	defer st.Close()
	a, err := run()
	if err != nil || a.Accepted != 2 || a.Provisional != 1 || a.Duplicates != 1 {
		t.Fatal(a, err)
	}
	v, err := st.Summary(t.Context(), model.Filter{Dataset: "demo"})
	if err != nil || v.Total != "5500" || v.Settled != 4 {
		t.Fatal(v, err)
	}
}

func TestInvalidBatchAndWideCounters(t *testing.T) {
	s := settings(t)
	st := openTest(t, s)
	defer st.Close()
	imp := source.Importer{Sink: st, Settings: s, Now: time.Now}
	path := filepath.Join(t.TempDir(), "input")
	ctx := t.Context()
	line := strings.Split(fixture(t, "flow.ndjson"), "\n")[5]
	run := func(raw string) error {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := imp.Run(ctx, path, "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
		return err
	}
	for _, bad := range []string{"{", strings.Repeat("x", 65537), strings.Replace(line, "fixture", "other", 1), strings.Replace(line, `"ip"`, `"link"`, 1)} {
		if err := run(line + "\n" + bad); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Fatal(err)
		}
		if _, err := st.Summary(ctx, model.Filter{Dataset: "demo"}); !errors.Is(err, model.ErrDataset) {
			t.Fatal("modified state", err)
		}
	}
	line = strings.Replace(line, "4000", "18446744073709551615", 1)
	if err := run(fmt.Sprintf("%s\n%s", line, strings.Replace(line, `"5"`, `"6"`, 1))); err != nil {
		t.Fatal(err)
	}
	if v, err := st.Summary(ctx, model.Filter{Dataset: "demo"}); err != nil || v.Total != "36893488147419103230" {
		t.Fatal(v, err)
	}
}
