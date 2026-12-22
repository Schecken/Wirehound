package httpapi

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/passive"
)

const schedulePath = "/api/v1/reputation/schedule"

const appSchedulePath = "/api/v1/applications/schedule"

type feedPlan struct {
	marker, source, state string
	interval              time.Duration
}

var dropPlan = feedPlan{"drop-daily.enabled", "spamhaus-daily", "drop-check.json", 24 * time.Hour}
var appPlan = feedPlan{"apps-weekly.enabled", "github-weekly", "apps-check.json", 7 * 24 * time.Hour}

type feedCheck struct {
	Last   time.Time
	Result string
}

func (h *server) feedEnabled(plan feedPlan) bool {
	if h.settings.DataDir == "" || !h.settings.Admin() {
		return false
	}
	info, err := os.Lstat(filepath.Join(h.settings.DataDir, plan.marker))
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}
func (h *server) scheduleEnabled() bool { return h.feedEnabled(dropPlan) }
func (h *server) feedStatus(plan feedPlan) (feedCheck, error) {
	var state feedCheck
	err := readSmall(filepath.Join(h.settings.DataDir, plan.state), &state)
	if os.IsNotExist(err) {
		err = nil
	}
	return state, err
}

// Persist the attempt before going online. A failed or interrupted check
// must not turn an hourly timer or repeated restarts into an hourly download.
func (h *server) beginFeed(plan feedPlan) bool {
	state, err := h.feedStatus(plan)
	if err != nil || h.now().Sub(state.Last) < plan.interval || !h.feedEnabled(plan) {
		return false
	}
	return h.saveFeedState(plan.state, feedCheck{h.now().UTC(), "Check incomplete"}) == nil
}
func (h *server) endFeed(plan feedPlan, ok bool) {
	result := "Update failed · kept local copy"
	if ok {
		result = "Checked successfully"
	}
	_ = h.saveFeedState(plan.state, feedCheck{h.now().UTC(), result})
}
func (h *server) feedApps() *passive.Applications {
	m, ok := h.settings.Plugins.(interface{ Applications() *passive.Applications })
	if !ok {
		return nil
	}
	return m.Applications()
}
func (h *server) scheduleAction(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || h.settings.DataDir == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf || r.URL.RawQuery != "" || r.ContentLength > 0 {
		fail(w, 403, "permission", "Reload Settings and check dashboard permissions.")
		return
	}
	plan := dropPlan
	if r.URL.Path == appSchedulePath {
		plan = appPlan
	}
	if r.Method != "GET" {
		if r.Method != "POST" || r.Header.Get("Origin") != origin || r.ContentLength != 0 {
			fail(w, 403, "permission", "Confirm this change.")
			return
		}
		path := filepath.Join(h.settings.DataDir, plan.marker)
		var err error
		switch r.Header.Get("X-Wirehound-Source") {
		case plan.source:
			if plan == appPlan {
				a := h.feedApps()
				if a == nil || a.Database == nil {
					fail(w, 409, "disabled", "Enable Applications first.")
					return
				}
			}

			var f *os.File
			f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				err = f.Close()
			} else if os.IsExist(err) && h.feedEnabled(plan) {
				err = nil
			}
		case "offline":
			err = os.Remove(path)
			if os.IsNotExist(err) {
				err = nil
			}
		default:
			fail(w, 400, "schedule", "Select a schedule.")
			return
		}
		if err != nil {
			fail(w, 503, "storage", "Unable to change schedule.")
			return
		}
	}
	enabled := h.feedEnabled(plan)
	if enabled && r.Method == "POST" {
		select {
		case h.feedWake <- struct{}{}:
		default:
		}
	}
	state, err := h.feedStatus(plan)
	if err != nil {
		state = feedCheck{Result: "Unreadable schedule history"}
	}
	reply(w, 200, map[string]any{"enabled": enabled, "last": state.Last.Unix(), "result": state.Result})
}
func (h *server) scheduledDownload(ctx context.Context) {
	d := &h.reputation
	if !h.scheduleEnabled() || !d.writing.TryLock() {
		return
	}
	defer d.writing.Unlock()
	old := d.current.Load()
	if old != nil && h.now().Sub(old.saved) < 24*time.Hour {
		return
	}
	if !h.beginFeed(dropPlan) {
		return
	}
	ok := false
	defer func() { h.endFeed(dropPlan, ok) }()
	body, err := d.download(ctx)
	if err != nil {
		return
	}
	defer body.Close()
	next, raw, err := parseFeed(body, h.now())
	if err != nil || old != nil && next.published.Before(old.published) || !h.scheduleEnabled() || d.save(raw) != nil {
		return
	}
	d.current.Store(next)
	ok = true
}
func (h *server) scheduledApps(ctx context.Context, transport http.RoundTripper) {
	if !h.feedEnabled(appPlan) || !h.directoryLock.TryLock() {
		return
	}
	defer h.directoryLock.Unlock()
	a := h.feedApps()
	if a == nil || a.Database == nil || !h.beginFeed(appPlan) {
		return
	}
	ok := false
	defer func() { h.endFeed(appPlan, ok) }()
	body, err := catalogDownload(ctx, transport)
	if err != nil {
		return
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, appdb.Limit+1))
	if err != nil || len(raw) > appdb.Limit || !h.feedEnabled(appPlan) || h.feedApps() != a || ctx.Err() != nil {
		return
	}
	ok = a.Database.Change("internet-once", raw) == nil
}
func (h *server) scheduledFeeds(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-h.feedWake:
		}
		h.scheduledDownload(ctx)
		h.scheduledApps(ctx, nil)
		h.scheduledRules(ctx, nil)
	}
}
