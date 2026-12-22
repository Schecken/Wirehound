//go:build linux && wirehound_openwrt

package httpapi

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
)

type routerWindow struct{ fake }

func (*routerWindow) Inspector(_ context.Context, q model.LocalQuery, span string, _ time.Time) (model.InspectorHistory, error) {
	return model.InspectorHistory{Pending: span == "window" && q.Dataset == "lab" && q.To.Sub(*q.From) == time.Hour}, nil
}

func TestRouterHourUsesBatchedWindow(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	s.History.Rollup = 5
	handler, _ := New(host, s, new(routerWindow), time.Now)
	handler.(*server).lan = &lanAccess{plain: true, host: host}
	r := httptest.NewRequest("GET", origin+"/?dataset=lab&from=2026-01-01T01:00:00Z&to=2026-01-01T02:00:00Z", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("expected incremental read, got %d", w.Code)
	}
}
func (*routerWindow) Datasets(context.Context) ([]string, error) { return []string{"lab"}, nil }
