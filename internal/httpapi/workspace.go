package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type gridPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

func (p gridPoint) valid() bool { return p.X >= 0 && p.X < 64 && p.Y >= 0 && p.Y < 128 }

type diagramGroup struct {
	Position *gridPoint `json:"position,omitempty"`
	Columns  int        `json:"columns,omitempty"`
	Rows     int        `json:"rows,omitempty"`
	Name     string     `json:"name"`
	Icon     string     `json:"icon"`
	Gateway  string     `json:"gateway,omitempty"`
	Route    bool       `json:"route"`
	Members  []string   `json:"members"`
}

const diagramLimit = 256 << 10

type displayChoice struct {
	Guest bool   `json:"guest,omitempty"`
	Name  string `json:"name,omitempty"`
	Icon  string `json:"icon,omitempty"`
}

type defaultSpace struct {
	gridPoint
	Columns int `json:"columns"`
	Rows    int `json:"rows"`
}

type diagram struct {
	SubnetNames map[string]string        `json:"subnetNames,omitempty"`
	Space       *defaultSpace            `json:"space,omitempty"`
	Positions   map[string]gridPoint     `json:"positions,omitempty"`
	VPN         []string                 `json:"vpn,omitempty"`
	Order       []string                 `json:"order,omitempty"`
	Groups      []diagramGroup           `json:"groups"`
	Devices     map[string]displayChoice `json:"devices"`
}

func parseDiagram(raw []byte) (*diagram, bool) {
	var view diagram
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&view) != nil || d.Decode(new(any)) != io.EOF || view.Groups == nil || len(view.Groups) > 64 || view.Devices == nil || len(view.Devices) > 1024 {
		return nil, false
	}
	if s := view.Space; s != nil && (!s.valid() || s.Columns < 1 || s.Rows < 1 || s.Columns > 64-s.X || s.Rows > 128-s.Y) {
		return nil, false
	}
	if len(view.Positions) > 1024 || len(view.VPN) > 16 || len(view.SubnetNames) > 64 {
		return nil, false
	}
	for cidr, name := range view.SubnetNames {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Masked().String() != cidr || !validDisplayName(name) || strings.TrimSpace(name) == "" {
			return nil, false
		}
	}
	for id, pos := range view.Positions {
		if !validDeviceKey(id) || !pos.valid() {
			return nil, false
		}
	}
	for _, cidr := range view.VPN {
		p, e := netip.ParsePrefix(cidr)
		if e != nil || !p.Addr().IsPrivate() || !p.Addr().Is4() || p.Bits() < 16 || p != p.Masked() {
			return nil, false
		}
	}
	if len(view.Order) > 1024 {
		return nil, false
	}
	ordered := map[string]bool{}
	for _, id := range view.Order {
		if ordered[id] || !validDeviceKey(id) {
			return nil, false
		}
		ordered[id] = true
	}
	for id, choice := range view.Devices {
		if !validName(id, choice.Name) || choice.Icon != "" && !validIcon(id, choice.Icon) {
			return nil, false
		}
	}
	seen := map[string]bool{}
	for _, g := range view.Groups {
		if g.Position != nil && !g.Position.valid() || g.Columns < 0 || g.Columns > 12 || g.Rows < 0 || g.Rows > 32 || !validDisplayName(g.Name) || strings.TrimSpace(g.Name) == "" || !validArtwork(g.Icon) || g.Members == nil || len(g.Members) > 512 {
			return nil, false
		}
		parent := g.Gateway == ""
		for _, id := range g.Members {
			if id == g.Gateway {
				parent = true
			}
			if seen[id] || !validDeviceKey(id) {
				return nil, false
			}
			seen[id] = true
		}
		if !parent {
			return nil, false
		}
	}
	return &view, true
}

// Only presentation choices are writable by the LAN viewer. Never change
// inferred identities, alert evidence, collector settings or administrator data.
func (h *server) workspace(w http.ResponseWriter, r *http.Request, origin string) {
	if h.settings.DataDir == "" || h.settings.ReceiverDataset == "" || r.URL.RawQuery != "" {
		fail(w, 404, "workspace", "Live workspace unavailable.")
		return
	}
	if r.Method != "GET" && (r.Method != "PUT" || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("If-Match") == "") {
		fail(w, 403, "workspace", "Use the current diagram.")
		return
	}
	h.diagramLock.Lock()
	defer h.diagramLock.Unlock()
	path, raw, view := h.readDiagram()
	if view == nil {
		fail(w, 503, "workspace", "Saved diagram unavailable.")
		return
	}
	tag := func(b []byte) string { return fmt.Sprintf("\"%x\"", sha256.Sum256(b)) }
	if r.Method == "PUT" {
		if r.Header.Get("If-Match") != tag(raw) {
			fail(w, 412, "workspace", "Diagram changed. Reload and retry.")
			return
		}
		var err error
		var ok bool
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, diagramLimit))
		view, ok = parseDiagram(raw)
		if err != nil || !ok {
			fail(w, 400, "workspace", "Invalid or oversized diagram.")
			return
		}
		tmp, e := os.CreateTemp(h.settings.DataDir, ".diagram-*")
		if e == nil {
			defer os.Remove(tmp.Name())
			_, e = tmp.Write(raw)
			if e == nil {
				e = tmp.Sync()
			}
			if closeErr := tmp.Close(); e == nil {
				e = closeErr
			}
			if e == nil {
				e = os.Rename(tmp.Name(), path)
			}
		}
		if e != nil {
			fail(w, 503, "workspace", "Cannot save diagram.")
			return
		}
	}
	h.diagramDevices = view.Devices
	if r.Method == "PUT" {

	}
	w.Header().Set("ETag", tag(raw))
	reply(w, 200, view)
}

// Call under diagramLock. Enforce the same limits on startup and on refresh.
func (h *server) readDiagram() (string, []byte, *diagram) {
	path := filepath.Join(h.settings.DataDir, fmt.Sprintf("diagram-%x.json", sha256.Sum256([]byte(h.settings.ReceiverDataset))))
	raw := []byte(`{"groups":[],"devices":{}}`)
	f, err := os.Open(path)
	if err == nil {
		raw, err = io.ReadAll(io.LimitReader(f, diagramLimit+1))
		f.Close()
	} else if os.IsNotExist(err) {
		err = nil
	}
	view, ok := parseDiagram(raw)
	if err != nil || len(raw) > diagramLimit || !ok {
		return path, nil, nil
	}
	return path, raw, view
}

// Maps are published whole and never mutated. Device polls reuse the last
// validated workspace even when the browser has not loaded the layout yet.
func (h *server) sharedDevices(dataset string) map[string]displayChoice {
	if h.settings.DataDir == "" || dataset == "" || dataset != h.settings.ReceiverDataset {
		return nil
	}
	h.diagramLock.Lock()
	defer h.diagramLock.Unlock()
	if h.diagramDevices == nil {
		if _, _, view := h.readDiagram(); view != nil {
			h.diagramDevices = view.Devices
		}
	}
	return h.diagramDevices
}
