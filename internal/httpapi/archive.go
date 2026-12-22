package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"wirehound/internal/model"
)

func (h *server) dailyArchive(w http.ResponseWriter, r *http.Request, origin string) {
	store, ok := h.data.(interface {
		Archive(int, string) (model.ArchiveInfo, error)
	})
	if !ok || !h.configure(r) || !h.settings.Admin() || h.settings.MonitorInterface == "" || h.settings.History.Rollup != 1 || h.csrf == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Archive unavailable.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	days := -1
	date := r.Header.Get("X-Wirehound-Day")
	valid := r.URL.RawQuery == "" && r.ContentLength == 0
	if r.Method == http.MethodPost {
		raw := r.Header.Get("X-Wirehound-Days")
		n, err := strconv.Atoi(raw)
		valid = valid && r.Header.Get("Origin") == origin && date == "" && len(r.Header.Values("X-Wirehound-Days")) == 1 && err == nil && n >= 0 && n <= 3650
		days = n
	} else {
		valid = valid && r.Method == http.MethodGet
		if date != "" {
			_, e := time.Parse(time.DateOnly, date)
			valid = valid && e == nil
		}
	}
	if !valid {
		fail(w, 400, "archive", "Choose up to 3650 days or a saved date.")
		return
	}
	select {
	case h.jobs <- struct{}{}:
		defer func() { <-h.jobs }()
	default:
		fail(w, 429, "busy", "Retry shortly.")
		return
	}
	info, err := store.Archive(days, date)
	if err != nil {
		fail(w, 409, "archive", "Check available space and saved dates.")
		return
	}
	reply(w, 200, info)
}
