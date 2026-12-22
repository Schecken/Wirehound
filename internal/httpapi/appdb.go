package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/learn"
	"wirehound/internal/passive"
)

func (h *server) applications(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.URL.RawQuery != "" {
		fail(w, 403, "access", "Configuration unavailable.")
		return
	}
	manager, ok := h.settings.Plugins.(interface{ Applications() *passive.Applications })
	if !ok {
		fail(w, 409, "disabled", "Enable Applications first.")
		return
	}
	a := manager.Applications()
	if a == nil || a.Database == nil {
		fail(w, 409, "disabled", "Enable Applications first.")
		return
	}
	db := a.Database
	status := func() any {
		s := struct {
			appdb.Status
			Learn      *learn.Model
			Feed       string
			LastAnswer int64
		}{Status: db.Status(), Feed: "Standalone"}
		if h.learner != nil {
			s.Learn = h.learner.Model()
		}
		if a.FeedUnavailable {
			s.Feed = "DNS companion unavailable"
		} else if a.Resolver != nil {
			s.Feed = "DNS companion"
			s.LastAnswer = a.Resolver.LastAnswer()
		}
		return s
	}
	if r.Method == "GET" {
		reply(w, 200, status())
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf || h.csrf == "" {
		fail(w, 403, "access", "Reload Settings.")
		return
	}
	if !h.directoryLock.TryLock() {
		fail(w, 409, "busy", "Another update is running.")
		return
	}
	defer h.directoryLock.Unlock()
	action := r.Header.Get("X-Wirehound-Source")
	var reader io.Reader = r.Body
	limit := 2048
	switch action {
	case "internet-once":
		if r.Header.Get("X-Wirehound-Confirm") != "github-once" || r.ContentLength != 0 {
			fail(w, 400, "confirm", "Confirm a single GitHub request.")
			return
		}
		body, err := catalogDownload(r.Context(), nil)
		if err != nil {
			fail(w, 502, "source", "GitHub download failed. No changes made.")
			return
		}
		defer body.Close()
		reader = body
		limit = appdb.Limit
	case "export":
		b, e := db.Export()
		if e != nil {
			fail(w, 500, "export", "Export unavailable.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=wirehound-applications.json")
		w.Write(b)
		return
	case "import":
		limit = 3 * appdb.Limit
	case "save", "delete", "rollback", "test":
	default:
		fail(w, 400, "action", "Unknown application action.")
		return
	}
	b, e := io.ReadAll(io.LimitReader(reader, int64(limit+1)))
	if e != nil || len(b) > limit {
		fail(w, 413, "size", "Application input is too large.")
		return
	}
	if action == "test" {
		var domain string
		if json.Unmarshal(b, &domain) != nil || len(domain) > 253 {
			fail(w, 400, "name", "Supply a domain.")
			return
		}
		rule, source := a.Resolve(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")))
		reply(w, 200, map[string]any{"Rule": rule, "Source": source})
		return
	}
	if manager.Applications() != a || db.Change(action, b) != nil {
		fail(w, 422, "catalog", "Invalid catalog, rule or plugin state. Previous data retained.")
		return
	}
	reply(w, 200, status())
}

func catalogDownload(ctx context.Context, transport http.RoundTripper) (io.ReadCloser, error) {
	if transport == nil {
		transport = &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, DisableCompression: true}
	}
	client := http.Client{Timeout: 25 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, appdb.Source, nil)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("GitHub returned %d", res.StatusCode)
	}
	return res.Body, nil
}
