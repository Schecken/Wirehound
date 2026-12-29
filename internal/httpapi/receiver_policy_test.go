package httpapi

import (
	"context"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/policy"
)

type receiverPolicySpy struct {
	fake
	registered []policy.EndpointRules
}

func (s *receiverPolicySpy) Pulse(context.Context, string, time.Time, bool) (model.Pulse, error) {
	on := true
	day := func() *model.Daily {
		return &model.Daily{Devices: map[string]*model.DailyDevice{"device": {
			AdDestinations: []model.AdDestination{{Provider: "Unity", Method: "HTTP Host", Fields: []string{"Advertising ID"}}},
		}}}
	}
	return model.Pulse{Today: day(), Yesterday: day(), AdFieldCheck: &on}, nil
}

func TestAdFieldsPermission(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	db := new(receiverPolicySpy)
	handler, code := New(host, cfg, db, time.Now)
	h := handler.(*server)
	cookie := login(handler, code, origin).Result().Cookies()[0]
	call := func(method, body, tag string, confirm bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+"/api/v1/endpoint-rules", strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", h.csrf)
		r.Header.Set("If-Match", tag)
		r.Header.Set("Content-Type", "application/json")
		if confirm {
			r.Header.Set("X-Wirehound-Ad-Fields", "change")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d, want %d", method, w.Code, want)
		}
		if h.lan != nil && h.lan.plain && strings.Contains(w.Body.String(), "AdFields") {
			t.Fatal("shared endpoint reader learned the private field preference")
		}
		return w.Header().Get("ETag")
	}
	assertVisible := func(allowed bool) {
		t.Helper()
		for _, path := range []string{"/api/v1/pulse", "/api/v1/pulse?history=1"} {
			w := request(handler, path, cookie)
			got := w.Body.String()
			if w.Code != 200 || strings.Count(got, "Unity") != 2 || strings.Contains(got, "AdFieldCheck") != allowed ||
				strings.Contains(got, "Advertising ID") != allowed || allowed && strings.Count(got, "Advertising ID") != 2 {
				t.Fatal("unexpected privacy response for role", h.settings.Role, path, w.Code)
			}
		}
	}
	const optIn = `{"AdFields":true,"AdMinutes":5}`
	tag := call("GET", "", "", false, 200)
	call("PUT", optIn, tag, false, 403)
	h.lan = &lanAccess{plain: true, host: host}
	call("PUT", optIn, tag, true, 403)
	assertVisible(false)
	h.lan = nil
	h.settings.Role = "view"
	call("PUT", optIn, tag, true, 403)
	assertVisible(false)
	h.settings.Role = "inspect"
	assertVisible(true)
	h.settings.Role = "admin"
	h.settings.MonitorInterface = ""
	call("PUT", optIn, tag, true, 403)
	assertVisible(false)
	h.settings.MonitorInterface = "test0"
	assertVisible(true)
	next := call("PUT", optIn, tag, true, 200)
	h.lan = &lanAccess{plain: true, host: host}
	shared := call("GET", "", "", false, 200)
	call("PUT", optIn, shared, false, 403)
	call("PUT", `{"AdMinutes":5}`, shared, false, 200)
	if !h.endpoints.AdFields {
		t.Fatal("a shared preference edit disabled the private setting")
	}
	h.lan = nil
	call("PUT", "{}", tag, true, 412)
	call("PUT", "{}", next, false, 403)
	h.loadEndpoints()
	if !h.endpoints.AdFields || h.endpoints.AdMinutes != 5 || len(db.registered) == 0 || !db.registered[len(db.registered)-1].AdFields {
		t.Fatal("explicit choice did not persist")
	}
	call("PUT", `{"AdMinutes":5}`, next, true, 200)
	if h.endpoints.AdFields || h.endpoints.AdMinutes != 5 {
		t.Fatal("opt-out affected existing settings")
	}
}

func (s *receiverPolicySpy) SetEndpoints(p policy.EndpointRules) {
	s.registered = append(s.registered, p)
}

func TestReceiverEndpointRegistration(t *testing.T) {
	rules := policy.EndpointRules{
		Labels:   map[string]string{"198.51.100.1": "media.example"},
		Services: map[string]string{"198.51.100.1": "Media"},
		Watch:    map[string]bool{"media.example": true}, AdMinutes: 5,
		Budgets: []policy.TrafficBudget{{Name: "Test", Members: []string{model.AddressKey("lab", "lan", "192.0.2.1")}, MB: 5}},
	}
	for _, tc := range []struct{ name, monitor string }{{"NetFlow", ""}, {"direct", "test0"}} {
		t.Run(tc.name, func(t *testing.T) {
			db := &receiverPolicySpy{}
			h := server{settings: config.Settings{ReceiverDataset: "lab", MonitorInterface: tc.monitor}, data: db}
			h.applyEndpoints(rules)
			if !reflect.DeepEqual(h.endpoints, rules) {
				t.Fatal("lost display rules")
			}
			if tc.monitor == "" {
				if len(db.registered) != 0 {
					t.Fatal("NetFlow registered monitor-only endpoint, ad or budget triggers")
				}
			} else if len(db.registered) != 1 || !reflect.DeepEqual(db.registered[0], rules) {
				t.Fatal("direct monitor did not register all triggers")
			}
		})
	}
}

func (s *receiverPolicySpy) ChartWeek(_ context.Context, _ string, now time.Time) ([]model.ChartDay, error) {
	return []model.ChartDay{{Day: now.Truncate(24 * time.Hour).Unix()}}, nil
}

func TestWeeklyPulse(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	handler, code := New(host, cfg, new(receiverPolicySpy), func() time.Time { return time.Unix(1761450111, 0) })
	cookie := login(handler, code, origin).Result().Cookies()[0]
	w := request(handler, "/api/v1/pulse?week=1", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"Now":1761450111`) || !strings.Contains(w.Body.String(), `"Days":[`) || strings.Contains(w.Body.String(), "Unity") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	if request(handler, "/api/v1/pulse?week=1&history=1", cookie).Code != 404 {
		t.Fatal("mixed query accepted")
	}
}
