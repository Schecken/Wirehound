package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/learn"

	"golang.org/x/net/netutil"
	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/web"
)

type Reader interface {
	Health(context.Context) error
	Summary(context.Context, model.Filter) (model.Summary, error)
	Datasets(context.Context) ([]string, error)
}

type server struct {
	endpoints      policy.EndpointRules
	learner        *appdb.DB
	history        learn.History
	lastTraining   string
	devices        map[string]netip.Addr
	remoteIPs      map[string]netip.Addr
	nextPTR        time.Time
	nextMDNS       time.Time
	nextTraining   time.Time
	lan            *lanAccess
	icons          iconSettings
	names          iconSettings
	diagramLock    sync.Mutex
	diagramDevices map[string]displayChoice // immutable snapshot, replaced on successful workspace write
	feedWake       chan struct{}
	ruleLock       sync.Mutex
	directoryLock  sync.Mutex
	adRefresh      time.Time
	reputation     reputation
	active         map[string]*job
	running        int
	jobWG          sync.WaitGroup
	host           string
	settings       config.Settings
	data           Reader
	now            func() time.Time
	expires        time.Time
	mu             sync.Mutex
	code, session  string
	csrf           string
	jobs           chan struct{}
}

var page = template.Must(template.New("index.html").Funcs(template.FuncMap{"number": number, "split": split}).ParseFS(web.Assets, "index.html"))

func token(size int) string {
	buf := make([]byte, size)
	rand.Read(buf)
	return hex.EncodeToString(buf)
}

func New(host string, s config.Settings, data Reader, now func() time.Time) (http.Handler, string) {
	h := &server{feedWake: make(chan struct{}, 1), host: host, settings: s, data: data, now: now, code: token(8), csrf: token(24), jobs: make(chan struct{}, 4)}
	h.loadAds()
	h.loadEndpoints()
	h.learner = appdb.OpenWithHistory(s.DataDir, &h.history)
	h.reputation.load(s.DataDir)
	h.icons.load(s.DataDir)
	h.names.names = true
	h.names.load(s.DataDir)

	return h, h.code
}

func Serve(ctx context.Context, s config.Settings, data Reader, out io.Writer) error {
	l, err := net.Listen("tcp", s.Server.Listen)
	if err != nil {
		return err
	}
	host := l.Addr().String()
	handler, code := New(host, s, data, time.Now)
	defer handler.(*server).stopJobs()
	defer l.Close()
	extra, err := handler.(*server).lanListener(l.Addr().(*net.TCPAddr).Port)
	if err != nil {
		return err
	}
	if a := handler.(*server).lan; a != nil && a.password != nil {
		fmt.Fprintln(out, "Fingerprint", a.password.fingerprint)
	}
	if extra != nil {
		defer extra.Close()
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	fmt.Fprintf(out, "Open http://%s/\nOne-time code: %s\n", host, code)
	worker, stop := context.WithCancel(ctx)
	defer stop()
	if s.MonitorInterface != "" && handler.(*server).learner != nil {
		done := make(chan struct{})
		go func() { defer close(done); handler.(*server).scheduledLearning(worker) }()
		defer func() { stop(); <-done }()
	}
	go handler.(*server).scheduledFeeds(worker)
	stopped := make(chan error, 2)
	if extra != nil {
		go func() { stopped <- srv.Serve(extra) }()
	}
	go func() { stopped <- srv.Serve(netutil.LimitListener(l, 32)) }()
	select {
	case err := <-stopped:
		srv.Close()
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(drain); err != nil {
			srv.Close()
			return err
		}
		if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, map[string]string{"code": code, "message": message})
}

func (h *server) login(w http.ResponseWriter, r *http.Request, origin string) {
	if r.Method != "POST" || r.Header.Get("Origin") != origin || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		fail(w, 403, "origin", "Submit the local sign-in form.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil {
		fail(w, 400, "form", "Invalid sign-in form.")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	submitted := strings.TrimSpace(r.PostForm.Get("code"))
	if r.TLS != nil && h.lan != nil {
		if h.lan.viewer {
			fail(w, 403, "viewer", "Use Services → Wirehound in OPNsense.")
			return
		}
		h.lan.login(w, r, submitted, h.now())
		return
	}
	if h.code == "" || subtle.ConstantTimeCompare([]byte(h.code), []byte(submitted)) != 1 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(403)
		page.Execute(w, map[string]any{"Login": true, "Rejected": true})
		return
	}
	h.code = ""
	h.session = token(32)
	h.expires = h.now().Add(24 * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: "wirehound_session", Value: h.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *server) authenticated(r *http.Request) bool {
	if r.TLS != nil && h.lan != nil {
		if h.lan.password != nil {
			return false
		}
		c, err := r.Cookie("__Host-wirehound")
		if err != nil {
			return false
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.now().Before(h.lan.sessions[c.Value])
	}
	c, err := r.Cookie("wirehound_session")
	if err != nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now().Before(h.expires) && h.session != "" && subtle.ConstantTimeCompare([]byte(h.session), []byte(c.Value)) == 1
}

// Shared LAN modes expose dashboard configuration only. The listener restricts
// source addresses. Individual handlers still enforce origin, token and role.
func (h *server) configure(r *http.Request) bool {
	return h.authenticated(r) || h.lan != nil && r.Host == h.lan.host && h.settings.ReceiverDataset != "" &&
		(r.TLS == nil && h.lan.plain || r.TLS != nil && h.lan.viewer)
}

type viewerKey struct{}

func (h *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	head := w.Header()
	head.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	head.Set("Cache-Control", "no-store")
	head.Set("X-Content-Type-Options", "nosniff")
	head.Set("Referrer-Policy", "same-origin")
	host := h.host
	plain := h.lan != nil && h.lan.plain && r.TLS == nil && r.Host == h.lan.host
	if plain {
		host = h.lan.host
	}
	origin := "http://" + host
	if r.TLS != nil {
		if h.lan != nil {
			host = h.lan.host
		}
		origin = "https://" + host
	}
	if r.Host != host || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != origin {
		fail(w, 403, "origin", "Use the printed loopback URL.")
		return
	}
	if r.TLS != nil && h.lan != nil && h.lan.password != nil && !h.passwordAccess(w, r, origin) {
		return
	}
	// LAN viewers may run bounded, local-only privacy checks on the live dataset.
	lanRules := r.Method == "POST" && r.URL.Path == "/rules" && (plain || r.TLS != nil && h.lan != nil && h.lan.viewer && !h.authenticated(r)) && h.settings.ReceiverDataset != "" && r.Header.Get("X-Wirehound-Policy") == "live"
	if (plain && r.URL.Path == "/session") || plain && !lanRules && r.Method != "GET" && r.URL.Path != "/api/v1/workspace" && !h.configure(r) {
		fail(w, 403, "viewer", "Read-only LAN viewer.")
		return
	}
	if r.URL.Path == "/api/v1/recordings" || r.URL.Path == jobPath || strings.HasPrefix(r.URL.Path, jobPath+"/") {
		if !h.settings.Inspect() {
			fail(w, 403, "role", "Inspection permission required.")
			return
		}
		h.recordings(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/device-icon" || r.URL.Path == "/api/v1/device-name" {
		h.deviceIcon(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/endpoint/ptr" && r.Method == "POST" {
		h.remotePTR(w, r, origin)
		return
	}
	if r.URL.Path == directoryPath {
		h.directory(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/learn" || r.URL.Path == "/api/v1/applications" && strings.HasPrefix(r.Header.Get("X-Wirehound-Source"), "learn-") {
		h.learning(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/endpoint-rules" {
		h.endpointRules(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/ad-services" {
		h.adServices(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/applications" {
		h.applications(w, r, origin)
		return
	}
	if r.URL.Path == pluginPath || strings.HasPrefix(r.URL.Path, pluginPath+"/") {
		h.pluginAction(w, r, origin)
		return
	}
	if r.URL.Path == signaturePath {
		h.packetRules(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/notifications" {
		h.notify(w, r, origin)
		return
	}
	if r.URL.Path == "/api/v1/archive" {
		h.dailyArchive(w, r, origin)
		return
	}
	if r.URL.Path == schedulePath || r.URL.Path == appSchedulePath {
		h.scheduleAction(w, r, origin)
		return
	}
	if r.URL.Path == updatePath {
		h.updateReputation(w, r, origin)
		return
	}
	if r.URL.Path == "/session" {
		h.login(w, r, origin)
		return
	}
	if r.Method == "POST" && (r.URL.Path == "/action" || r.URL.Path == "/rules") {
		shared := h.lan != nil && r.Host == h.lan.host && (plain || r.TLS != nil && h.lan.viewer)
		if shared && r.URL.Path == "/rules" && !lanRules || (!lanRules && !h.configure(r)) || r.Header.Get("Origin") != origin {
			fail(w, 403, "origin", "Use the local dashboard.")
			return
		}
		if !h.settings.Admin() {
			fail(w, 403, "role", "Administration permission required.")
			return
		}
		limit := int64(2048)
		if r.URL.Path == "/rules" {
			limit = 200 << 10
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if r.ParseForm() != nil || (!lanRules && r.PostForm.Get("csrf") != h.csrf) || (shared && r.PostForm.Get("dataset") != h.settings.ReceiverDataset) {
			fail(w, 403, "csrf", "Reload the page.")
			return
		}
		if r.URL.Path == "/rules" {
			select {
			case h.jobs <- struct{}{}:
				defer func() { <-h.jobs }()
			default:
				fail(w, 429, "busy", "Retry shortly.")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			writer, ok := h.data.(interface {
				Evaluate(context.Context, string, policy.Config, bool) (policy.Preview, error)
			})
			c, err := policy.Parse([]byte(r.PostForm.Get("policy")))
			mode := r.PostForm.Get("mode")
			if !ok || err != nil || len(c.Rules) == 0 || len(c.Routes) != 0 || (mode != "preview" && mode != "apply") {
				fail(w, 400, "policy", "Check the rules. Configure delivery routes only in a local file.")
				return
			}
			evaluate := writer.Evaluate
			if lanRules {
				recent, ok := h.data.(interface {
					EvaluateRecent(context.Context, string, policy.Config, bool) (policy.Preview, error)
				})
				if !ok || len(c.Rules) > 16 {
					fail(w, 400, "policy", "Choose up to 16 local rules.")
					return
				}
				for _, rule := range c.Rules {
					if len(rule.Routes) != 0 {
						fail(w, 400, "policy", "Delivery routes are unavailable.")
						return
					}
				}
				evaluate = recent.EvaluateRecent
			}
			result, err := evaluate(ctx, r.PostForm.Get("dataset"), c, mode == "apply")
			if err != nil {
				fail(w, 400, "evaluation", "Check retained events, storage and revision numbers. Increment the revision when changing a rule.")
				return
			}
			reply(w, 200, result)
			return
		}
		if r.PostForm.Get("kind") == "country-mute" {
			writer, ok := h.data.(interface {
				SetCountryMute(context.Context, string, string, string, string) error
			})
			id := r.PostForm.Get("dataset")
			if !ok || id != h.settings.ReceiverDataset || writer.SetCountryMute(r.Context(), id, r.PostForm.Get("country"), r.PostForm.Get("target"), r.PostForm.Get("operation")) != nil {
				fail(w, 400, "country", "Check the country and exact endpoint. Up to 128 exceptions per dataset.")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.PostForm.Get("kind") == "country-watch" {
			reader, ok := h.data.(interface {
				SetCountries(context.Context, string, []string) error
			})
			id := r.PostForm.Get("dataset")
			if !ok || id != h.settings.ReceiverDataset || reader.SetCountries(r.Context(), id, strings.Fields(r.PostForm.Get("countries"))) != nil {
				fail(w, 400, "countries", "Check selected countries.")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.PostForm.Get("kind") == "signature" {
			writer, ok := h.data.(interface {
				ReviewAlert(context.Context, string, string, string, string) error
			})
			if !ok || writer.ReviewAlert(r.Context(), r.PostForm.Get("dataset"), r.PostForm.Get("id"), r.PostForm.Get("state"), r.PostForm.Get("version")) != nil {
				fail(w, 409, "alert", "The alert changed. Refresh and review it again.")
				return
			}
			if r.Header.Get("X-Wirehound-Review") == "1" {
				w.WriteHeader(204)
				return
			}
			http.Redirect(w, r, "/?dataset="+url.QueryEscape(r.PostForm.Get("dataset"))+"#alerts", 303)
			return
		}
		writer, ok := h.data.(interface {
			DatasetAction(context.Context, string, string, string, time.Time, time.Time) error
		})
		now := h.now()
		if !ok || writer.DatasetAction(r.Context(), r.PostForm.Get("dataset"), r.PostForm.Get("id"), r.PostForm.Get("state"), now, now.Add(time.Hour)) != nil {
			fail(w, 400, "action", "Check the finding and action.")
			return
		}
		if r.Header.Get("X-Wirehound-Review") == "1" {
			w.WriteHeader(204)
			return
		}
		http.Redirect(w, r, "/?dataset="+url.QueryEscape(r.PostForm.Get("dataset"))+"#alerts", 303)
		return
	}
	if r.Method != "GET" && !(r.URL.Path == "/api/v1/workspace" && r.Method == "PUT") {
		fail(w, 405, "method", "Use GET.")
		return
	}
	switch r.URL.Path {
	case "/pulse.js", "/marks.js", "/applications.js", "/countries.js", "/style.css", "/hound.svg", "/world.svg", "/app.js", "/time.js", "/profile.js", "/local.js", "/household.js", "/settings.js", "/settings.css", "/privacy.js", "/privacy.css", "/behaviour.css":
		b, _ := web.Assets.ReadFile(r.URL.Path[1:])
		if strings.HasSuffix(r.URL.Path, ".js") {
			head.Set("Content-Type", "text/javascript")
		} else if strings.HasSuffix(r.URL.Path, ".css") {
			head.Set("Content-Type", "text/css")
		} else {
			head.Set("Content-Type", "image/svg+xml")
		}
		w.Write(b)
		return
	}
	viewer := plain || (r.TLS != nil && h.lan != nil && h.lan.viewer && !h.authenticated(r))
	if r.URL.Path == "/admin" && h.lan != nil && h.lan.viewer && r.TLS != nil {
		c, err := r.Cookie("__Host-wh-grant")
		if err == nil {
			h.mu.Lock()
			ok := h.lan.redeem(w, c.Value, h.now())
			h.mu.Unlock()
			if ok {
				http.Redirect(w, r, "/#settings", http.StatusSeeOther)
				return
			}
		}
		if !viewer {
			http.Redirect(w, r, "/#settings", http.StatusSeeOther)
			return
		}
		fail(w, 403, "viewer", "Open administration from Services → Wirehound in OPNsense.")
		return
	}
	if viewer {
		switch r.URL.Path {
		case "/", "/api/v1/pulse", "/api/v1/privacy-incidents", "/api/v1/privacy-history", "/api/v1/endpoint", "/api/v1/country-events", "/api/v1/country-groups", "/api/v1/alert-flows", "/api/v1/inspector", "/api/v1/local", "/api/v1/trend", "/api/v1/workspace", "/api/v1/hostname":
		default:
			fail(w, 403, "viewer", "Read-only LAN viewer.")
			return
		}
		ds := h.settings.ReceiverDataset
		q, err := url.ParseQuery(r.URL.RawQuery)
		if ds == "" || err != nil || len(q["dataset"]) > 1 || q.Get("dataset") != "" && q.Get("dataset") != ds {
			fail(w, 403, "viewer", "Only live data is shared.")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), viewerKey{}, true))
	} else if !h.authenticated(r) {
		if r.URL.Path == "/admin" && r.TLS != nil || r.URL.Path == "/" {
			page.Execute(w, map[string]any{"Login": true, "Persistent": r.TLS != nil && h.lan != nil})
			return
		}
		fail(w, 401, "session", "Sign in with the terminal code.")
		return
	}
	select {
	case h.jobs <- struct{}{}:
		defer func() { <-h.jobs }()
	default:
		fail(w, 429, "busy", "Retry shortly.")
		return
	}
	budget := 5 * time.Second
	if r.URL.Path == "/api/v1/local" {
		// Leave four seconds of write headroom for a bounded board response.
		budget = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	switch r.URL.Path {
	case "/api/v1/endpoint":
		h.endpoint(ctx, w, r)
		return
	case "/api/v1/hostname":
		h.hostname(w, r)
		return
	case "/api/v1/workspace":
		h.workspace(w, r, origin)
		return
	case "/export":
		if !h.settings.Export() {
			fail(w, 403, "role", "Export permission required.")
			return
		}
		h.export(ctx, w, r)
	case "/api/v1/country-groups":
		q := r.URL.Query()
		reader, ok := h.data.(interface {
			CountryGroups(context.Context, string, string, string) (model.CountryGroups, error)
		})
		if !ok || len(q) != 3 || len(q["dataset"]) != 1 || len(q["country"]) != 1 || len(q["view"]) != 1 {
			fail(w, 400, "country", "Select a country watch.")
			return
		}
		result, e := reader.CountryGroups(ctx, q.Get("dataset"), q.Get("country"), q.Get("view"))
		if e != nil {
			fail(w, 400, "country", "Could not group country records.")
			return
		}
		if names := h.sharedDevices(q.Get("dataset")); len(names) > 0 {
			for i := range result.Groups {
				g := &result.Groups[i]
				g.CurrentName = names[model.AddressKey(q.Get("dataset"), g.Scope, g.Client)].Name
			}
		}
		reply(w, 200, result)
	case "/api/v1/country-events":
		q := r.URL.Query()
		reader, ok := h.data.(interface {
			CountryEvents(context.Context, string, string, string) (model.CountryPage, error)
		})
		if !ok || len(q["dataset"]) != 1 || len(q["country"]) > 1 || len(q["cursor"]) > 1 || len(q) > 3 {
			fail(w, 400, "country", "Select a country watch.")
			return
		}
		result, e := reader.CountryEvents(ctx, q.Get("dataset"), q.Get("country"), q.Get("cursor"))
		if e != nil {
			fail(w, 400, "country", "Could not load country records.")
			return
		}
		reply(w, 200, result)
	case "/api/v1/alert-flows":
		q := r.URL.Query()
		reader, ok := h.data.(interface {
			AlertFlows(context.Context, string, string) (model.AlertEvidence, error)
		})
		if !ok || len(q) != 2 || len(q["dataset"]) != 1 || !model.ValidID(q.Get("dataset")) || len(q["id"]) != 1 || len(q.Get("id")) > 512 || q.Get("id") == "" {
			fail(w, 400, "alert", "Select a recorded alert.")
			return
		}
		result, e := reader.AlertFlows(ctx, q.Get("dataset"), q.Get("id"))
		if e != nil {
			fail(w, 404, "alert", "Alert evidence unavailable.")
			return
		}
		labelFlows(q.Get("dataset"), result.Flows, h.sharedDevices(q.Get("dataset")))
		reply(w, 200, result)
	case "/api/v1/privacy-incidents":
		reader, ok := h.data.(interface {
			PrivacyIncidents(context.Context, string, int64) (model.PrivacyIncidents, error)
		})
		now := h.now().UTC().Truncate(24 * time.Hour)
		if r.URL.RawQuery == "day=yesterday" {
			now = now.AddDate(0, 0, -1)
		} else if r.URL.RawQuery != "day=today" {
			fail(w, 400, "privacy", "Choose today or yesterday.")
			return
		}
		if !ok || h.settings.ReceiverDataset == "" || h.settings.MonitorInterface == "" || h.settings.History.Rollup != 1 || r.ContentLength != 0 {
			fail(w, 404, "privacy", "Detailed history unavailable.")
			return
		}
		report, err := reader.PrivacyIncidents(ctx, h.settings.ReceiverDataset, now.Unix())
		if err != nil {
			fail(w, 503, "privacy", "History busy. Try again shortly.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, report)
	case "/api/v1/privacy-history":
		h.privacyHistory(ctx, w, r, viewer)
	case "/api/v1/pulse":
		if r.URL.RawQuery == "week=1" && h.settings.ReceiverDataset != "" {
			reader, ok := h.data.(interface {
				ChartWeek(context.Context, string, time.Time) ([]model.ChartDay, error)
			})
			if !ok {
				fail(w, 404, "week", "Daily comparison unavailable.")
				return
			}
			now := h.now().UTC()
			days, e := reader.ChartWeek(ctx, h.settings.ReceiverDataset, now)
			if e != nil {
				fail(w, 503, "week", "History busy. Try again shortly.")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			reply(w, 200, struct {
				Now  int64
				Days []model.ChartDay
			}{now.Unix(), days})
			return
		}
		if r.URL.RawQuery == "probe=1" && h.settings.ReceiverDataset != "" {
			reader, ok := h.data.(interface {
				MonitorProbe(context.Context, string) (model.MonitorProbe, error)
			})
			if !ok {
				fail(w, 503, "probe", "Probe unavailable.")
				return
			}
			v, e := reader.MonitorProbe(ctx, h.settings.ReceiverDataset)
			if e != nil {
				fail(w, 503, "probe", "Monitor busy.")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			reply(w, 200, v)
			return
		}
		reader, ok := h.data.(interface {
			Pulse(context.Context, string, time.Time, bool) (model.Pulse, error)
		})
		if !ok || h.settings.ReceiverDataset == "" || (r.URL.RawQuery != "" && r.URL.RawQuery != "history=1") {
			fail(w, 404, "pulse", "Live monitoring unavailable.")
			return
		}
		v, e := reader.Pulse(ctx, h.settings.ReceiverDataset, h.now(), r.URL.RawQuery != "")
		if e != nil {
			fail(w, 503, "pulse", "History busy. Try again shortly.")
			return
		}
		// The store returns an isolated snapshot. A shared viewer can see
		// the ordinary traffic report, but never the new field evidence.
		if viewer || !h.settings.Inspect() || h.settings.MonitorInterface == "" {
			v.AdFieldCheck = nil
			for _, day := range []*model.Daily{v.Today, v.Yesterday} {
				if day == nil {
					continue
				}
				for _, d := range day.Devices {
					for i := range d.AdDestinations {
						d.AdDestinations[i].Fields = nil
					}
				}
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, v)
	case "/api/v1/inspector":
		h.inspector(ctx, w, r)
	case "/api/v1/trend":
		q := r.URL.Query()
		span := q.Get("span")
		reader, ok := h.data.(interface {
			Trend(context.Context, string, time.Time, string) ([]model.Rank, error)
		})
		if !ok || len(q) != 2 || q.Get("dataset") != h.settings.ReceiverDataset || q.Get("dataset") == "" || (span != "hour" && span != "day" && span != "week" && span != "month") {
			fail(w, 400, "range", "Choose a live dataset and a supported range.")
			return
		}
		bins, err := reader.Trend(ctx, q.Get("dataset"), h.now(), span)
		if err != nil {
			fail(w, 503, "storage", "History unavailable.")
			return
		}
		reply(w, 200, bins)
	case "/api/v1/local":
		h.local(ctx, w, r)
	case "/api/v1/health":
		if err := h.data.Health(ctx); err != nil {
			fail(w, 503, "storage", "Storage unavailable.")
			return
		}
		reply(w, 200, map[string]any{"state": "ready", "messages": []string{}})
	case "/api/v1/capabilities":
		reply(w, 200, map[string]any{"profile": h.settings.Profile, "features": h.settings.Features()})
	case "/", "/api/v1/overview", "/api/v1/usage", "/api/v1/report":
		h.overview(ctx, w, r)
	default:
		fail(w, 404, "route", "Unknown page.")
	}
}
