package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/policy"
)

type testAdSource struct {
	fake
	custom policy.AdList
}

func (d *testAdSource) ReplaceAdList(l policy.AdList) { d.custom = l }
func TestAdSettings(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), ReceiverDataset: "test"}
	db := &testAdSource{}
	handler, _ := New(host, s, db, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	call := func(method, token, tag, raw string, want int) string {
		r := httptest.NewRequest(method, origin+"/api/v1/ad-services", strings.NewReader(raw))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("If-Match", tag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", method, w.Code, want)
		}
		if method == "GET" && want == 200 && !strings.Contains(w.Body.String(), "o.isx.unity3d.com") {
			t.Fatal("missing preset")
		}
		return w.Header().Get("ETag")
	}
	tag := call("GET", h.csrf, "", "", 200)
	call("POST", h.csrf, "", "", 400)
	call("PUT", "", tag, "{}", 403)
	const entry = `{"metrics.example.org":{"Category":"Ads","Provider":"Sample"}}`
	for _, bad := range []string{"org", "127.0.0.1", "*.test", "https://example.com", "o.isx.unity3d.com"} {
		call("PUT", h.csrf, tag, strings.Replace(entry, "metrics.example.org", bad, 1), 400)
	}
	next := call("PUT", h.csrf, tag, entry, 200)
	call("PUT", h.csrf, tag, "{}", 412)
	db.custom = nil
	h.loadAds()
	if v, ok := db.custom.Lookup("sub.metrics.example.org"); !ok || v.Provider != "Sample" {
		t.Fatal(v)
	}
	call("PUT", h.csrf, next, "{}", 200)
	if len(db.custom) > 0 {
		t.Fatal("removal failed")
	}
}

func TestEndpointSettings(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), ReceiverDataset: "test"}
	handler, _ := New(host, s, &testAdSource{}, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	call := func(method, token, tag, body string, want int) string {
		r := httptest.NewRequest(method, origin+"/api/v1/endpoint-rules", strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("If-Match", tag)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(method, w.Code, w.Body.String())
		}
		return w.Header().Get("ETag")
	}
	tag := call("GET", h.csrf, "", "", 200)
	call("PUT", "", tag, "{}", 403)
	call("PUT", h.csrf, tag, `{"Labels":{"127.0.0.1":"site.example.org"}}`, 400)
	call("PUT", h.csrf, tag, `{"Watch":{"*.example.org":true}}`, 400)
	call("PUT", h.csrf, tag, `{"Services":{"192.168.1.1":"Netflix"}}`, 400)
	call("PUT", h.csrf, tag, `{"Services":{"198.51.100.1":"  "}}`, 400)
	call("PUT", h.csrf, tag, `{"Services":{"198.51.100.1":"Netflix"},"Watch":{"site.example.org":true},"Labels":{"198.51.100.1":"site.example.org"},"AdMinutes":5}`, 200)
	call("PUT", h.csrf, tag, "{}", 412)
	h.loadEndpoints()
	if h.endpoints.Services["198.51.100.1"] != "Netflix" || h.endpoints.Labels["198.51.100.1"] != "site.example.org" || h.endpoints.AdMinutes != 5 || !h.endpoints.Watch["site.example.org"] {
		t.Fatal(h.endpoints)
	}
}

func TestSavedTagServiceSurvivesCatalogueExpansion(t *testing.T) {
	const saved = `{"www.googletagmanager.com":{"Provider":"Local","Category":"Analytics"}}`
	h := &server{settings: config.Settings{DataDir: t.TempDir()}}
	list, ok := decodeAds([]byte(saved), nil)
	if !ok || savePreferences(h.settings.DataDir, "ad-services.json", list) != nil {
		t.Fatal("fixture")
	}
	existing, ok := h.readAds()
	if !ok {
		t.Fatal("pre-upgrade list rejected")
	}
	updated, ok := decodeAds([]byte(strings.TrimSuffix(saved, "}")+`,"example.org":{"Provider":"Other","Category":"Ads"}}`), existing)
	if !ok {
		t.Fatal("cannot preserve local entry")
	}
	if s, ok := updated.Lookup(policy.GoogleTagHost); !ok || s.Provider != "Local" || s.Purpose(policy.GoogleTagHost) != "" {
		t.Fatal(s)
	}
	if _, ok := decodeAds([]byte(saved), policy.AdList{}); ok {
		t.Fatal("new shadow entry allowed")
	}
	if _, ok := decodeAds([]byte(strings.Replace(saved, "Local", "Changed", 1)), existing); ok {
		t.Fatal("edit bypassed catalogue protection")
	}
	removed, ok := decodeAds([]byte("{}"), existing)
	if s, found := removed.Lookup(policy.GoogleTagHost); !ok || !found || s.Provider != "Google" {
		t.Fatal("missing builtin after removal")
	}
	removed["googletagmanager.com"] = policy.AdService{Category: "Analytics", Provider: "Local"}
	if s, _ := removed.Lookup(policy.GoogleTagHost); s.Provider != "Local" {
		t.Fatal("shadowed local parent")
	}
}
