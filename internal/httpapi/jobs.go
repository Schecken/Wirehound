package httpapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"wirehound/internal/capture"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

const jobPath = "/api/v1/capture-jobs"

type job struct {
	expiry  *time.Timer
	cancel  context.CancelFunc
	done    chan struct{}
	packets []capture.Packet
	problem string
}

func (h *server) release(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if j := h.active[id]; j != nil {
		j.expiry.Stop()
		j.cancel()
		delete(h.active, id)
	}
}
func (h *server) recordings(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.authenticated(r) {
		fail(w, 401, "session", "Sign in first.")
		return
	}
	if r.Method != "GET" && (r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf) {
		fail(w, 403, "csrf", "Reload the page.")
		return
	}
	select {
	case h.jobs <- struct{}{}:
		defer func() { <-h.jobs }()
	default:
		fail(w, 429, "busy", "Retry shortly.")
		return
	}
	ring := capture.NewRing(h.settings)
	if r.URL.Path == "/api/v1/recordings" && r.Method == "GET" {
		m, e := ring.List()
		if e != nil {
			fail(w, 503, "ring", "Manifest unavailable.")
			return
		}
		reply(w, 200, map[string]any{"Manifest": m, "Decoder": h.settings.Limits.Jobs > 0 && config.TShark() != "", "Export": h.settings.AllowRingExport && h.settings.Export()})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.URL.Path == jobPath && r.Method == "POST" {
		var q struct {
			capture.Query
			Dataset string
			Frames  []int
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || len(q.Filter) > 256 || !q.Deep && q.Filter != "" {
			fail(w, 400, "query", "Check query.")
			return
		}
		reader, ok := h.data.(evidence)
		if q.Dataset != "" {
			if !ok || !model.ValidID(q.Dataset) || !q.Deep || len(q.Frames) < 1 || len(q.Frames) > 64 || len(q.Segments) > 0 || q.Address != "" || q.From != nil || q.To != nil {
				fail(w, 400, "selection", "Choose 1–64 imported frames.")
				return
			}
			for i, n := range q.Frames {
				if n < 1 || i > 0 && q.Frames[i-1] >= n {
					fail(w, 400, "selection", "Choose unique ordered frames.")
					return
				}
			}
		} else if len(q.Segments) < 1 || len(q.Segments) > 16 || len(q.Frames) > 0 {
			fail(w, 400, "selection", "Choose 1–16 closed segments.")
			return
		}
		if q.Deep && (h.settings.Limits.Jobs == 0 || config.TShark() == "") {
			fail(w, 503, "decoder", "Decoder unavailable.")
			return
		}
		h.mu.Lock()
		if h.active == nil {
			h.active = make(map[string]*job)
		}
		if len(h.active) >= min(2, max(1, h.settings.Limits.Jobs)) || h.running >= min(2, max(1, h.settings.Limits.Jobs)) {
			h.mu.Unlock()
			fail(w, 429, "busy", "Release the previous job.")
			return
		}
		id := token(16)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		j := &job{cancel: cancel, done: make(chan struct{})}
		j.expiry = time.AfterFunc(2*time.Minute, func() { h.release(id) })
		h.active[id] = j
		h.jobWG.Add(1)
		h.running++
		h.mu.Unlock()
		go func() {
			defer h.jobWG.Done()
			defer cancel()
			var p []capture.Packet
			var e error
			if q.Dataset == "" {
				p, e = ring.Inspect(ctx, q.Query)
			} else {
				var frames []capture.Frame
				frames, e = reader.Frames(ctx, model.Selection{Filter: model.Filter{Dataset: q.Dataset}}, q.Frames)
				if e == nil {
					p, e = capture.DecodeSelected(ctx, q.Dataset, frames, q.Filter)
				} else {
					e = capture.ErrGone
				}
			}
			if errors.Is(e, capture.ErrGone) {
				j.problem = "Missing or changed capture. Refresh the selection."
			} else if e != nil {
				j.problem = "Job failed. Check filter, decoder and 4 MiB / 4096 packet limit."
			} else {
				j.packets = p
			}
			h.mu.Lock()
			h.running--
			close(j.done)
			h.mu.Unlock()
		}()

		reply(w, 202, map[string]string{"ID": id})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, jobPath+"/")
	h.mu.Lock()
	j := h.active[id]
	h.mu.Unlock()
	if j == nil {
		fail(w, 410, "expired", "Job expired or unavailable.")
		return
	}
	if r.Method == "DELETE" {
		h.release(id)
		w.WriteHeader(204)
		return
	}
	select {
	case <-j.done:
	default:
		reply(w, 202, map[string]string{"State": "running"})
		return
	}
	if j.problem != "" {
		fail(w, 422, "job", j.problem)
		return
	}
	if r.Method == "POST" {
		if !h.settings.AllowRingExport || !h.settings.Export() {
			fail(w, 403, "export", "Ring downloads disabled.")
			return
		}
		var ids []int
		if json.NewDecoder(r.Body).Decode(&ids) != nil || len(ids) < 1 || len(ids) > 64 {
			fail(w, 400, "selection", "Choose 1–64 packets.")
			return
		}
		var frames []capture.Frame
		var refs []string
		prev := -1
		for _, i := range ids {
			if i <= prev || i >= len(j.packets) {
				fail(w, 400, "selection", "Choose ordered packet indices.")
				return
			}
			prev = i
			p := j.packets[i]
			frames = append(frames, p.Frame)
			refs = append(refs, p.Segment+"/"+strconv.Itoa(p.Ordinal))
		}
		b, e := capture.Export(frames)
		if e != nil || ring.Audit("export", refs) != nil {
			fail(w, 503, "audit", "Unable to record download.")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=selection.pcapng")
		w.Write(b)
		return
	}
	if r.Method != "GET" {
		fail(w, 405, "method", "Unsupported request.")
		return
	}
	offset := 0
	if r.URL.Query().Has("offset") {
		var e error
		offset, e = strconv.Atoi(r.URL.Query().Get("offset"))
		if e != nil || offset < 0 || offset > len(j.packets) {
			fail(w, 400, "offset", "Invalid page.")
			return
		}
	}
	end := min(offset+50, len(j.packets))
	var raw string
	if r.URL.Query().Has("packet") {
		n, e := strconv.Atoi(r.URL.Query().Get("packet"))
		if e != nil || n < offset || n >= end {
			fail(w, 400, "packet", "Invalid packet.")
			return
		}
		data := j.packets[n].Frame.Data
		raw = hex.Dump(data[:min(len(data), 4096)])
	}
	reply(w, 200, map[string]any{"State": "ready", "Total": len(j.packets), "Packets": j.packets[offset:end], "Hex": raw})
}

func (h *server) stopJobs() {
	h.mu.Lock()
	for id, j := range h.active {
		j.expiry.Stop()
		j.cancel()
		delete(h.active, id)
	}
	h.mu.Unlock()
	h.jobWG.Wait()
}
