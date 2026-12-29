package httpapi

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

type incidentSpy struct {
	fake
	id  string
	day int64
}

func (s *incidentSpy) PrivacyIncidents(_ context.Context, id string, day int64) (model.PrivacyIncidents, error) {
	s.id = id
	s.day = day
	return model.PrivacyIncidents{Through: day}, nil
}
func TestIncidentScope(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	cfg.History.Rollup = 1
	db := new(incidentSpy)
	now := time.Date(2026, 1, 12, 7, 0, 0, 0, time.UTC)
	handler, code := New(host, cfg, db, func() time.Time { return now })
	cookie := login(handler, code, origin).Result().Cookies()[0]
	for q, status := range map[string]int{"today": 200, "yesterday": 200, "today&dataset=other": 400, "today&day=today": 400, "tomorrow": 400} {
		r := httptest.NewRequest("GET", origin+"/api/v1/privacy-incidents?day="+q, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %d %s", q, w.Code, w.Body.String())
		}
		if status == 200 {
			day := now.Truncate(24 * time.Hour).Unix()
			if q == "yesterday" {
				day -= 86400
			}
			if db.id != "lab" || db.day != day || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(q)
			}
		}
	}
}
