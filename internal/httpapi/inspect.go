package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"wirehound/internal/capture"
	"wirehound/internal/model"
)

type evidence interface {
	Inspect(context.Context, model.Selection) (*model.Inspection, error)
	Frames(context.Context, model.Selection, []int) ([]capture.Frame, error)
}

func selection(q url.Values) (s model.Selection, ok bool) {
	for _, key := range []string{"device", "conversation", "after", "packet"} {
		if len(q[key]) > 1 || len(q.Get(key)) > 512 {
			return s, false
		}
	}
	s.Device = q.Get("device")
	s.Conversation = q.Get("conversation")
	if s.Conversation != "" && s.Device == "" {
		return s, false
	}
	for k, p := range map[string]*int{"packet": &s.Packet, "after": &s.After} {
		if q.Has(k) {
			v, e := strconv.Atoi(q.Get(k))
			if e != nil || v < 0 || v > 500000 {
				return s, false
			}
			*p = v
		}
	}
	for _, key := range []string{"device", "conversation", "after", "packet"} {
		q.Del(key)
	}
	return s, true
}
func (h *server) export(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	raw := q["frame"]
	q.Del("frame")
	sel, ok := selection(q)
	f, err := filters(q, true)
	if e != nil || !ok || err != nil || f.Dataset == "" || len(raw) == 0 || len(raw) > 64 {
		fail(w, 400, "selection", "Choose 1–64 frames.")
		return
	}
	sel.Filter = f
	var ids []int
	last := 0
	for _, v := range raw {
		n, e := strconv.Atoi(v)
		if e != nil || n <= last {
			fail(w, 400, "selection", "Select unique frames in order.")
			return
		}
		ids = append(ids, n)
		last = n
	}
	reader, ok := h.data.(evidence)
	if !ok {
		fail(w, 503, "storage", "Evidence unavailable.")
		return
	}
	frames, err := reader.Frames(ctx, sel, ids)
	if err != nil {
		fail(w, 410, "evidence", "Check the source file or select fewer frames (4 MiB limit).")
		return
	}
	b, err := capture.Export(frames)
	if err != nil {
		fail(w, 400, "selection", "Check selected frames.")
		return
	}
	refs := make([]string, len(ids))
	for i, id := range ids {
		refs[i] = f.Dataset + "/" + strconv.Itoa(id)
	}
	if capture.NewRing(h.settings).Audit("offline export", refs) != nil {
		fail(w, 503, "audit", "Unable to audit export.")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="wirehound.pcapng"`)
	w.Write(b)
}
