package httpapi

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"wirehound/internal/learn"
)

type trainingReader interface {
	Training(context.Context, string) ([]learn.Sample, error)
}

// All changes and the bounded history share directoryLock.
// The immutable active model is read without locking on dashboard requests.
func (h *server) train(ctx context.Context) (int, string) {
	src, ok := h.data.(trainingReader)
	if !ok || h.settings.MonitorInterface == "" || h.settings.ReceiverDataset == "" {
		return 409, "Training needs a live interface monitor."
	}
	now := h.now()
	if now.Before(h.nextTraining) {
		return 429, "Wait one minute between runs."
	}
	h.nextTraining = now.Add(time.Minute)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	samples, err := src.Training(ctx, h.settings.ReceiverDataset)
	if err != nil {
		return 503, "Training read unavailable. The model is unchanged."
	}
	before := h.learner.Model()
	next, m := h.history.Advance(samples, before, now)
	if !slices.Equal(next.Samples, h.history.Samples) || next.Last != h.history.Last || !reflect.DeepEqual(m, before) {
		if h.learner.Checkpoint(next, m) != nil {
			return 500, "Could not save training progress."
		}
		h.history = next
	}
	if m == nil {
		return 200, "Collecting evidence. No patterns currently qualify."
	}
	return 200, "Local training complete."

}
func (h *server) scheduledLearning(ctx context.Context) {
	tick := time.NewTicker(30 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if h.directoryLock.TryLock() {
				if h.learner.AutoLearn() {
					_, h.lastTraining = h.train(ctx)
				}
				h.directoryLock.Unlock()
			}
		}
	}
}
func (h *server) learning(w http.ResponseWriter, r *http.Request, origin string) {
	if h.learner == nil || !h.configure(r) || !h.settings.Admin() || r.URL.RawQuery != "" {
		fail(w, 403, "access", "Configuration unavailable.")
		return
	}
	action := ""
	if r.Method != "GET" {
		if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf || h.csrf == "" {
			fail(w, 403, "access", "Reload Settings.")
			return
		}
		action = r.Header.Get("X-Wirehound-Source")
		if !strings.HasPrefix(action, "learn-") || action != "learn-import" && r.ContentLength != 0 {
			fail(w, 400, "body", "Invalid training request.")
			return
		}
	}
	if !h.directoryLock.TryLock() {
		fail(w, 409, "busy", "Another update is running.")
		return
	}
	defer h.directoryLock.Unlock()
	db := h.learner
	switch action {
	case "":
	case "learn-on", "learn-off":
		on := action == "learn-on"
		if on && (h.settings.MonitorInterface == "" || h.settings.ReceiverDataset == "") {
			fail(w, 409, "source", "A live interface is required.")
			return
		}
		if db.Schedule(on) != nil {
			fail(w, 500, "save", "Could not save schedule.")
			return
		}
	case "learn-export":
		m := db.Model()
		if m == nil {
			fail(w, 409, "empty", "No model installed.")
			return
		}
		w.Header().Set("Content-Disposition", "attachment; filename=wirehound-activity.json")
		reply(w, 200, m)
		return
	case "learn-import":
		raw, e := io.ReadAll(io.LimitReader(r.Body, learn.MaxFile+1))
		if e != nil || db.ImportModel(raw) != nil {
			fail(w, 400, "invalid", "Invalid activity model. Check format and size.")
			return
		}
		h.history = learn.History{}
		h.lastTraining = "Model imported."
	case "learn-remove":
		if db.Schedule(false) != nil || db.SetModel(nil) != nil {
			fail(w, 500, "remove", "Could not remove the model.")
			return
		}
		h.history = learn.History{}
		h.lastTraining = "Model removed. Learning is off."
	case "learn-train":
		code, msg := h.train(r.Context())
		h.lastTraining = msg
		if code != 200 {
			fail(w, code, "training", msg)
			return
		}
	default:
		fail(w, 400, "action", "Unknown training action.")
		return
	}
	reply(w, 200, map[string]any{"Retained": len(h.history.Samples), "RetentionDays": learn.Days, "Learn": db.Model(), "Automatic": db.AutoLearn(), "Status": h.lastTraining})
}
