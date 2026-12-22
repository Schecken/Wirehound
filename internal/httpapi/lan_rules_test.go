package httpapi

import (
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/source"
	"wirehound/internal/store"
)

func TestLANLocalAlertRules(t *testing.T) {
	s, err := config.Load(config.Options{DataDir: filepath.Join(t.TempDir(), "data")})
	if err != nil {
		t.Fatal(err)
	}
	s.ReceiverDataset = "demo"
	st, err := store.Open(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	imp := source.Importer{Settings: s, Sink: st, Now: time.Now}
	if _, err = imp.Run(t.Context(), "../../contracts/flow.ndjson", "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); err != nil {
		t.Fatal(err)
	}
	handler, _ := New(host, s, st, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	const rules = `{"Rules":[{"ID":"lan-local","Enabled":true,"Kind":"local-only","Severity":3,"Revision":1,"WindowMinutes":10}]}`
	post := func(src, header, ds, mode, c string, want int) {
		t.Helper()
		v := url.Values{"mode": {mode}, "policy": {c}, "dataset": {ds}}
		r := httptest.NewRequest("POST", origin+"/rules", strings.NewReader(v.Encode()))
		r.Header.Set("Origin", src)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Wirehound-Policy", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	post(origin, "", "demo", "apply", rules, 403)
	post("https://wrong.invalid", "live", "demo", "apply", rules, 403)
	post(origin, "live", "other", "apply", rules, 403)
	post(origin, "live", "demo", "apply", strings.Replace(rules, `"Rules"`, `"Routes":[{"ID":"test","Channel":"webhook","Mode":"immediate","Zone":"UTC"}],"Rules"`, 1), 400)
	post(origin, "live", "demo", "preview", rules, 200)
	if saved, err := st.LocalRules(t.Context(), "demo"); err != nil || saved != "" {
		t.Fatal("preview persisted", err)
	}
	post(origin, "live", "demo", "apply", rules, 200)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/", nil))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "lan-local") || !strings.Contains(body, "data-live-policy") || !strings.Contains(body, h.csrf) || !strings.Contains(body, `id="updates"`) {
		t.Fatalf("invalid LAN dashboard %d", w.Code)
	}
}

func TestSharedDashboardConfiguration(t *testing.T) {
	for _, plain := range []bool{true, false} {
		handler, _ := New(host, config.Settings{DataDir: t.TempDir(), ReceiverDataset: "live"}, &fake{}, time.Now)
		h := handler.(*server)
		h.lan = &lanAccess{host: host, plain: plain, viewer: !plain}
		base := "https://" + host
		if plain {
			base = origin
		}
		for _, test := range []struct {
			origin, csrf string
			status       int
		}{{base, "", 403}, {"https://wrong.invalid", h.csrf, 403}, {base, h.csrf, 200}} {
			r := httptest.NewRequest("POST", base+schedulePath, nil)
			r.Header.Set("Origin", test.origin)
			r.Header.Set("X-Wirehound-CSRF", test.csrf)
			r.Header.Set("X-Wirehound-Source", "offline")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != test.status || h.scheduleEnabled() {
				t.Fatal(plain, w.Code, w.Body.String())
			}
		}
	}
}
