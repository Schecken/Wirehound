package httpapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/source"
	"wirehound/internal/store"
)

func TestPrefixes(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("../../contracts/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var want struct {
		Dataset string   `json:"dataset_id"`
		CIDRs   []string `json:"local_cidrs"`
		Up      []int    `json:"upload_bytes_after_each_row"`
		Down    []int    `json:"download_bytes_after_each_row"`
	}
	if err := json.Unmarshal(read("expected.json"), &want); err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(read("flow.ndjson"))), "\n")
	root := t.TempDir()
	s, err := config.Load(config.Options{DataDir: filepath.Join(root, "store")})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h, code := New(host, s, st, time.Now)
	c := login(h, code, origin).Result().Cookies()[0]
	if w := request(h, "/", c); !strings.Contains(w.Body.String(), "No history yet") {
		t.Fatal(w.Body)
	}
	for query, status := range map[string]int{"": 400, "?dataset=missing": 404, "?dataset=demo&to=bad": 400, "?dataset=demo&from=2026-01-01T00:00:01Z&to=2026-01-01T00:00:01Z": 400, "?dataset=demo&dataset=other": 400, "?dataset=demo&unknown=1": 400} {
		if w := request(h, "/api/v1/overview"+query, c); w.Code != status {
			t.Fatal(query, w.Code)
		}
	}
	imp := source.Importer{Settings: s, Sink: st, Now: time.Now}
	for i := range rows {
		path := filepath.Join(root, "prefix.ndjson")
		if err = os.WriteFile(path, []byte(strings.Join(rows[:i+1], "\n")), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = imp.Run(t.Context(), path, want.Dataset, []netip.Prefix{netip.MustParsePrefix(want.CIDRs[0])}); err != nil {
			t.Fatal(err)
		}
		api := request(h, "/api/v1/overview?dataset=demo", c)
		var v model.Overview
		if err = json.Unmarshal(api.Body.Bytes(), &v); err != nil || api.Code != 200 {
			t.Fatal(api.Body, err)
		}
		total := fmt.Sprint(want.Up[i] + want.Down[i])
		if v.Total != total || v.Unknown != total || v.Unlocated != total || v.Upload != fmt.Sprint(want.Up[i]) || v.Download != fmt.Sprint(want.Down[i]) {
			t.Fatal(i, v)
		}
		html := request(h, "/", c)
		for k, n := range map[string]string{"total": total, "upload": v.Upload, "download": v.Download} {
			if !strings.Contains(html.Body.String(), `data-counter="`+k+`" data-volume-label="`+n+`">`+number(n)+" B<") {
				t.Fatal(i, k, html.Body)
			}
		}
	}
}

func TestUnavailable(t *testing.T) {
	h, code := New(host, config.Settings{}, &fake{os.ErrPermission}, time.Now)
	c := login(h, code, origin).Result().Cookies()[0]
	for _, path := range []string{"/", "/api/v1/overview?dataset=demo"} {
		w := request(h, path, c)
		if w.Code != 503 || strings.Contains(w.Body.String(), "total_bytes") || strings.Contains(w.Body.String(), "data-counter") {
			t.Fatal(w.Code, w.Body)
		}
	}
}
