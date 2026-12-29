package httpapi

import (
	"context"
	"encoding/hex"
	"net/http"
	"time"

	"wirehound/internal/model"
)

// Keep even opaque device keys out of URLs, history and referrers. Headers
// select the current device snapshot, never an arbitrary historical dataset.
func (h *server) privacyHistory(ctx context.Context, w http.ResponseWriter, r *http.Request, viewer bool) {
	reader, ok := h.data.(interface {
		PrivacyHistory(context.Context, string, int64, int, bool) ([]model.ProviderDay, error)
	})
	device := r.Header.Get("X-Wirehound-Device")
	day, err := time.Parse(time.DateOnly, r.Header.Get("X-Wirehound-Day"))
	now := h.now().UTC().Truncate(24 * time.Hour)
	_, badKey := hex.DecodeString(device)
	if !ok || h.settings.ReceiverDataset == "" || len(device) != 64 || badKey != nil ||
		len(r.Header.Values("X-Wirehound-Device")) != 1 || len(r.Header.Values("X-Wirehound-Day")) != 1 ||
		err != nil || !day.Equal(now) && !day.Equal(now.AddDate(0, 0, -1)) ||
		r.ContentLength != 0 || r.URL.RawQuery != "days=7" && r.URL.RawQuery != "days=30" {
		fail(w, 400, "privacy", "Choose a device in today's or yesterday's report.")
		return
	}
	days := 7
	if r.URL.RawQuery == "days=30" {
		if !h.settings.Admin() || h.settings.MonitorInterface == "" || h.settings.History.Rollup != 1 ||
			h.csrf == "" || len(r.Header.Values("X-Wirehound-CSRF")) != 1 || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
			fail(w, 403, "privacy", "Saved reports unavailable.")
			return
		}
		days = 30
	}
	fields := !viewer && h.settings.Inspect() && h.settings.MonitorInterface != ""
	v, e := reader.PrivacyHistory(ctx, device, day.Unix(), days, fields)
	if e != nil {
		fail(w, 409, "privacy", "Device history unavailable. Refresh the daily report.")
		return
	}
	if !fields {
		for _, d := range v {
			for i := range d.Providers {
				d.Providers[i].Fields = nil
			}
		}
	}
	reply(w, 200, v)
}
