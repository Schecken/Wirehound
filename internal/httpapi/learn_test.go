package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/config"
	"wirehound/internal/learn"
	"wirehound/internal/model"
	"wirehound/internal/passive"
)

type trainingPlugins struct{ app *passive.Applications }

func (p trainingPlugins) Applications() *passive.Applications  { return p.app }
func (trainingPlugins) List() []config.Plugin                  { return nil }
func (trainingPlugins) Change(string, string, io.Reader) error { return nil }

type trainingSource struct {
	fake
	end int64
}

func (src trainingSource) Training(context.Context, string) ([]learn.Sample, error) {
	var samples []learn.Sample
	end := src.end
	if end == 0 {
		end = time.Now().Unix() / 10
	}
	for i := end; i > end-40; i-- {
		samples = append(samples, learn.Sample{Second: i * 10, Shape: 25, Category: "Streaming"}, learn.Sample{Second: i * 10, Shape: 1, Category: "Music"})
	}
	return samples, nil
}
func (trainingSource) Local(context.Context, model.LocalQuery) (model.LocalSnapshot, error) {
	p := uint16(443)
	f := model.LocalFlow{Protocol: "TCP", Direction: "download", Bytes: "1500000", Packets: "1000", Port: &p, Evidence: "Unknown", Service: "HTTPS", Category: "Unknown"}
	named := f
	named.Service = "Radio"
	named.Evidence = "Direct"
	summary := f
	summary.Summary = true
	return model.LocalSnapshot{Flows: []model.LocalFlow{f, named, summary}}, nil
}
func TestLearnAPI(t *testing.T) {
	db, err := appdb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := trainingPlugins{&passive.Applications{Database: db}}
	api, code := New(host, config.Settings{DataDir: t.TempDir(), ReceiverDataset: "lab", MonitorInterface: "lan", Plugins: p}, &trainingSource{}, time.Now)
	h := api.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	train := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", origin+"/api/v1/applications", nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("X-Wirehound-Source", "learn-train")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	train("missing", 403)
	train(h.csrf, 200)
	train(h.csrf, 429)
	w := request(h, "/api/v1/local?dataset=lab&layout=flows", cookie)
	var out model.LocalSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Flows) != 3 {
		t.Fatal(w.Code, w.Body)
	}
	f := out.Flows
	if !strings.Contains(f[0].Activity, "Learn estimate · Streaming") || f[0].Service != "HTTPS" || f[0].Category != "Unknown" || f[1].Activity != "" || f[2].Activity != "" {
		t.Fatal(f)
	}
}

func TestCoreLearningWithoutPlugins(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), ReceiverDataset: "lab", MonitorInterface: "lan"}
	api, code := New(host, s, &trainingSource{}, time.Now)
	h := api.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	for _, action := range []string{"learn-on", "learn-train", "learn-off", "learn-remove"} {
		r := httptest.NewRequest("POST", origin+"/api/v1/learn", nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", h.csrf)
		r.Header.Set("X-Wirehound-Source", action)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		d := appdb.OpenLearner(s.DataDir)
		if w.Code != 200 || d.AutoLearn() != (action == "learn-on" || action == "learn-train") || (d.Model() != nil) != (action == "learn-train" || action == "learn-off") {
			t.Fatal(action, w.Code, w.Body)
		}
	}
}
