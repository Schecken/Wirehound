package httpapi

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
)

type privacyReader struct {
	fake
	fields bool
}

func (p *privacyReader) PrivacyHistory(_ context.Context, _ string, stamp int64, _ int, fields bool) ([]model.ProviderDay, error) {
	p.fields = fields
	// A fake that ignores redaction exercises the second check at the boundary.
	return []model.ProviderDay{{Day: stamp - 86400, Providers: []model.ProviderTotal{{Name: "Unity", Fields: []string{"Coordinates"}}}}}, nil
}

type inboxChanges struct{ fake }

func (*inboxChanges) Datasets(context.Context) ([]string, error) { return []string{"lab"}, nil }
func (*inboxChanges) AlertInbox(context.Context, model.Filter, bool, bool, int) (model.Summary, error) {
	return model.Summary{}, nil
}
func (*inboxChanges) ProviderChanges(now time.Time) []model.ProviderChange {
	return []model.ProviderChange{{Key: strings.Repeat("c", 64), Scope: "lan", IP: "192.0.2.7", Day: now.UTC().Truncate(24 * time.Hour).Unix(), Count: 6, Typical: 2, Days: 5}}
}

func TestProviderChangePanel(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	cfg.History.Rollup = 1
	handler, code := New(host, cfg, new(inboxChanges), time.Now)
	cookie := login(handler, code, origin).Result().Cookies()[0]
	for _, test := range []struct {
		q, tab, offset string
		show           bool
	}{
		{"", "open", "0", true}, {"", "history", "0", false}, {"", "open", "100", false},
		{"?dataset=lab&scope=lan", "open", "0", false}, {"?dataset=lab&from=2026-01-01T00:00:00Z", "open", "0", false},
	} {
		r := httptest.NewRequest("GET", origin+"/"+test.q, nil)
		r.AddCookie(cookie)
		r.Header.Set("X-Wirehound-Panel", "inbox")
		r.Header.Set("X-Wirehound-Inbox", test.tab)
		r.Header.Set("X-Wirehound-Offset", test.offset)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), "6 providers · typically 2 across 5 days") != test.show || strings.Contains(w.Body.String(), `data-report="Privacy" data-report-key="`+strings.Repeat("c", 64)+`" data-report-day="`) != test.show {
			t.Fatal(test, w.Code, w.Body.String())
		}
	}
}

func TestPrivacyHistoryAccess(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	cfg.History.Rollup = 1
	data := new(privacyReader)
	handler, code := New(host, cfg, data, time.Now)
	h := handler.(*server)
	cookie := login(handler, code, origin).Result().Cookies()[0]
	key := strings.Repeat("a", 64)
	check := func(q, device, token string, status int, access bool) {
		t.Helper()
		r := httptest.NewRequest("GET", origin+"/api/v1/privacy-history?"+q, nil)
		r.Header.Set("X-Wirehound-Device", device)
		r.Header.Set("X-Wirehound-Day", time.Now().UTC().Format(time.DateOnly))
		r.Header.Set("X-Wirehound-CSRF", token)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Code == 200 && (data.fields != access || strings.Contains(w.Body.String(), "Coordinates") != access || !strings.Contains(w.Body.String(), "Unity") || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatal(w.Code, w.Body.String(), data.fields)
		}
	}
	check("days=7", key, "", 200, true)
	check("days=14", key, "", 400, false)
	check("days=7&days=7", key, "", 400, false)
	check("days=7", "plain-device-name", "", 400, false)
	check("days=30", key, "", 403, false)
	check("days=30", key, h.csrf, 200, true)
	h.lan = &lanAccess{plain: true, host: host}
	check("days=7", key, "", 200, false)
	check("days=30", key, h.csrf, 200, false)
	h.lan = nil
	h.settings.Role = "view"
	check("days=7", key, "", 200, false)
	check("days=30", key, h.csrf, 403, false)
	h.settings.Role = "inspect"
	check("days=7", key, "", 200, true)
	h.settings.MonitorInterface = ""
	check("days=7", key, "", 200, false)
}
