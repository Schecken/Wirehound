package httpapi

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

type archiveFake struct {
	fake
	days int
}

func (a *archiveFake) Archive(n int, date string) (model.ArchiveInfo, error) {
	if n >= 0 {
		a.days = n
	}
	return model.ArchiveInfo{Days: a.days}, nil
}
func TestArchiveSettings(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
	s.History.Rollup = 1
	data := new(archiveFake)
	handler, _ := New(host, s, data, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	call := func(source, token, days string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", origin+"/api/v1/archive", nil)
		r.Header.Set("Origin", source)
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("X-Wirehound-Days", days)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	call(origin, "", "90", 403)
	call("https://wrong.invalid", h.csrf, "90", 403)
	call(origin, h.csrf, "4000", 400)
	call(origin, h.csrf, "90", 200)
	if data.days != 90 {
		t.Fatal(data.days)
	}
	h.settings.History.Rollup = 5
	call(origin, h.csrf, "0", 403)
}

type previewCatalog []config.Plugin

func (p previewCatalog) List() []config.Plugin                { return p }
func (previewCatalog) Change(string, string, io.Reader) error { return nil }

func TestAtharTileInSampledAndFullModes(t *testing.T) {
	for _, full := range []bool{false, true} {
		plugins := previewCatalog{{ID: "apps", Name: "Applications"}}
		if full {
			plugins = append(plugins, config.Plugin{ID: "athar", Name: "Athar"})
		}
		s := config.Settings{Plugins: plugins, DataDir: t.TempDir(), MonitorInterface: "test0", ReceiverDataset: "lab"}
		s.Profile = "heavy"
		h, code := New(host, s, &fake{}, time.Now)
		cookie := login(h, code, origin).Result().Cookies()[0]
		w := request(h, "/", cookie)
		page := w.Body.String()
		if w.Code != 200 || strings.Count(page, `id="module-athar"`) != 1 || strings.Contains(page, `data-plugin="athar"`) != full {
			t.Fatalf("full=%t status=%d athar tiles=%d", full, w.Code, strings.Count(page, `id="module-athar"`))
		}
	}
}
