package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"wirehound/contracts"
	"wirehound/internal/config"
	"wirehound/internal/intel"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

// Group decimal digits without ever passing counters through floating point.
func number(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func split(part, total string) int {
	n, ok := new(big.Int).SetString(part, 10)
	if !ok {
		return 0
	}
	d, ok := new(big.Int).SetString(total, 10)
	if !ok || d.Sign() == 0 {
		return 0
	}
	n.Mul(n, big.NewInt(1000))
	return int(n.Quo(n, d).Int64())
}

func byteShare(part, total string) string {
	share := split(part, total)
	if share == 0 && part != "0" {
		return "<0.1%"
	}
	return fmt.Sprintf("%d.%d%%", share/10, share%10)
}

// The store excludes peer names from AdCheckedBytes. Use the same outside
// denominator for the headline and progress bar. Usage always retains all bytes.
func (v *view) nameContext(a model.AdCheck, total string) {
	var all, named, checked, tunnel, peer big.Int
	for _, value := range []struct {
		n    *big.Int
		text string
	}{{&all, total}, {&named, a.HostnameBytes}, {&checked, a.AdCheckedBytes},
		{&tunnel, a.WireGuardBytes}, {&peer, a.WireGuardNamed}} {
		if _, ok := value.n.SetString(value.text, 10); !ok || value.n.Sign() < 0 {
			return
		}
	}
	if named.Cmp(&all) > 0 || checked.Cmp(&named) > 0 {
		return
	}
	if tunnel.Cmp(&all) > 0 || peer.Cmp(&named) > 0 || peer.Cmp(&tunnel) > 0 {
		return
	}
	all.Sub(&all, &tunnel)
	named.Sub(&named, &peer)
	if named.Cmp(&all) > 0 || checked.Cmp(&named) > 0 {
		return
	}
	v.NamesLimited = checked.Cmp(&named) < 0
	v.AdBase = all.String()
	if tunnel.Sign() == 0 {
		return
	}
	v.TunnelBytes = tunnel.String()
	v.TunnelShare = byteShare(a.WireGuardBytes, total)
	if all.Sign() > 0 {
		v.OutsideCoverage = byteShare(named.String(), all.String())
	}
}

type view struct {
	ProviderChanges                                   []model.ProviderChange
	traceNames                                        map[string]displayChoice
	Ads                                               *model.AdContacts
	AdCheckedBytes, AdCoverage, AdSampleNote          string
	AdBase, TunnelBytes, TunnelShare, OutsideCoverage string
	NamesLimited                                      bool
	Notifications                                     bool
	ArchiveAvailable                                  bool
	GuestCIDR, MainCIDR                               string
	CaptureWarning, CaptureDetail, CounterDetail      string
	Archive                                           bool
	Offset                                            int
	LastTraffic                                       string
	WatchCountries                                    string
	LANRules                                          bool
	Viewer, Plain, PluginCatalog, EncryptedStorage    bool
	Gateway                                           string
	Plugins                                           []config.Plugin
	Directory                                         *intel.Status
	MonitorInterface                                  string
	PacketCoverage                                    string
	PacketRuleStatus                                  string
	PrivateEngine                                     bool
	FeedStatus, FeedURL                               string
	Receiver, Rolling                                 bool
	Refresh                                           int
	Admin, InspectAccess, ExportAccess                bool
	Privacy                                           string
	CSRF                                              string
	Inputs                                            map[string]string
	Query                                             url.Values

	Selection                         model.Selection
	Inspect                           *model.Inspection
	Profile, From, To, Error, Dataset string
	Features                          map[string]string
	Datasets                          []string
	Result                            *model.Summary
	Login, Rejected                   bool
}

func (v view) Router() bool { return config.Router }

// Explain missing engines without granting actions for a restricted catalog.
func (v view) MissingPlugins() []config.Plugin {
	var out []config.Plugin
	for _, p := range []config.Plugin{
		{ID: "apps", Name: "Applications", Description: "Matches visible website names to known apps."},
		{ID: "ndpi", Name: "nDPI", Description: "Identifies services from small packet samples."},
		{ID: "athar", Name: "Athar", Description: "Recognises software from readable web replies. It cannot read encrypted pages."},
		{ID: "suricata", Name: "Suricata", Description: "Checks traffic against security rules and raises local alerts."},
	} {
		found := false
		for _, active := range v.Plugins {
			if active.ID == p.ID {
				found = true
				break
			}
		}
		if found {
			continue
		}
		p.State = "Requires a compatible monitor with plugins"
		if config.Router {
			p.State = "No compatible package for this router"
		} else if v.PluginCatalog {
			p.State = "Requires full capture"
			if p.ID == "ndpi" {
				p.State = "Requires sampled capture and a compatible package"
			}
		}
		out = append(out, p)
	}
	return out
}

// A geolocated peer alone does not mean a watch fired.
func (v view) OpenCountry(code string) bool {
	if v.Result != nil && !v.Archive {
		for _, r := range v.Result.Reviews {
			if r.Country == code && r.State == "open" {
				return true
			}
		}
	}
	return false
}

func (h *server) networkFilters(q url.Values, html bool) (model.Filter, error) {
	values, ok := q["network"]
	if !ok {
		return filters(q, html)
	}
	if len(values) != 1 || (values[0] != "guest" && values[0] != "main") || !h.settings.GuestPrefix.IsValid() || q.Get("dataset") == "" || q.Get("dataset") != h.settings.ReceiverDataset {
		return model.Filter{}, errors.New("Choose a configured network.")
	}
	delete(q, "network")
	f, err := filters(q, html)
	q["network"] = values
	f.Network = values[0]
	f.GuestPrefix = h.settings.GuestPrefix
	return f, err
}

func filters(q url.Values, html bool) (model.Filter, error) {
	var f model.Filter
	invalid := errors.New("Choose one dataset and use UTC times with the start before the end.")
	fields := map[string]*string{"scope": &f.Scope, "client": &f.Client, "country": &f.Country, "domain": &f.Domain, "service": &f.Service, "protocol": &f.Protocol, "direction": &f.Direction, "q": &f.Search, "category": &f.Category}
	for k, v := range q {
		if ptr, ok := fields[k]; ok {
			if len(v) != 1 || len(v[0]) > 512 {
				return f, invalid
			}
			*ptr = v[0]
			continue
		}
		if len(v) != 1 || k != "dataset" && k != "from" && k != "to" {
			return f, invalid
		}
	}
	switch f.Direction {
	case "", "upload", "download", "internal", "unknown":
	default:
		return f, errors.New("Choose upload, download, internal or unknown.")
	}
	f.Dataset = q.Get("dataset")
	if !model.ValidID(f.Dataset) && (!html || q.Has("dataset")) {
		return f, invalid
	}
	for key, dest := range map[string]**time.Time{"from": &f.From, "to": &f.To} {
		if !q.Has(key) || html && q.Get(key) == "" {
			continue
		}
		t, err := model.Time(q.Get(key))
		if err != nil {
			return f, invalid
		}
		*dest = &t
	}
	if f.From != nil && f.To != nil && !f.From.Before(*f.To) {
		return f, invalid
	}
	return f, nil
}

func (h *server) overview(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	html := r.URL.Path == "/"
	v := view{Admin: h.settings.Admin(), InspectAccess: h.settings.Inspect(), ExportAccess: h.settings.Export(), Privacy: contracts.Privacy, CSRF: h.csrf, Profile: h.settings.Profile}
	v.Notifications = h.settings.Notifier != nil
	v.PluginCatalog = h.settings.Plugins != nil
	v.EncryptedStorage = h.settings.Storage.RequireEncryption
	if ctx.Value(viewerKey{}) == true {
		v.Viewer = true
		v.LANRules = h.settings.Admin() && h.settings.ReceiverDataset != ""
		v.Plain = r.TLS == nil
		v.Admin = v.LANRules
		v.InspectAccess = false
		v.ExportAccess = false
		if !v.Admin {
			v.CSRF = ""
		}
	}
	displayError := func(status int, code, message string) {
		if !html {
			fail(w, status, code, message)
			return
		}
		v.Error = message
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		page.Execute(w, v)
	}
	q, parseErr := url.ParseQuery(r.URL.RawQuery)
	if html {
		var ok bool
		v.Selection, ok = selection(q)
		if !ok {
			displayError(400, "selection", "Invalid packet selection.")
			return
		}
	}
	f, err := h.networkFilters(q, html)
	if parseErr != nil || err != nil {
		displayError(400, "filter", "Check the dataset and UTC time range. Use RFC3339 timestamps ending in Z, with start before end.")
		return
	}
	if html {
		if h.settings.Plugins != nil && v.Admin && r.Header.Get("X-Wirehound-Panel") == "" {
			v.Plugins = h.settings.Plugins.List()
		}
		if h.settings.Heavy != nil {
			v.PrivateEngine = true
			v.PacketRuleStatus = h.settings.Heavy.Status()
		} else if h.settings.PacketRules != nil {
			v.PacketRuleStatus = h.settings.PacketRules.Status()
		}
		if h.settings.Directory != nil {
			d := h.settings.Directory.Status()
			v.Directory = &d
		}
		v.FeedStatus = h.reputation.current.Load().status()
		v.FeedURL = dropURL
		v.Features = h.settings.Features()
		v.Datasets, err = h.data.Datasets(ctx)
		if err != nil {
			displayError(503, "storage", "Storage unavailable. Retry after checking the database.")
			return
		}
		receiver := h.settings.ReceiverDataset
		if receiver != "" && (f.Dataset == "" || f.Dataset == receiver) {
			v.Receiver = true
			if h.settings.GuestPrefix.IsValid() {
				v.GuestCIDR = h.settings.GuestPrefix.String()
			}
			if h.lan != nil {
				if host, _, err := net.SplitHostPort(h.lan.host); err == nil {
					v.Gateway = host
				}
			}
			// Prefer the most specific monitored network containing the gateway.
			// Headless receivers use the first configured local prefix.
			gateway, _ := netip.ParseAddr(v.Gateway)
			best := -1
			for _, network := range h.settings.LocalNetworks {
				if !network.IsValid() || network.Masked() == h.settings.GuestPrefix.Masked() {
					continue
				}
				if v.MainCIDR == "" {
					v.MainCIDR = network.Masked().String()
				}
				if network.Contains(gateway) && network.Bits() > best {
					best = network.Bits()
					v.MainCIDR = network.Masked().String()
				}
			}
			v.MonitorInterface = h.settings.MonitorInterface
			v.ArchiveAvailable = v.Admin && v.MonitorInterface != "" && h.settings.History.Rollup == 1
			v.Refresh = h.settings.Server.Refresh
			v.Dataset = receiver
			if r.Header.Get("X-Wirehound-Panel") == "" {
				if reader, ok := h.data.(interface {
					Countries(context.Context, string) (string, error)
				}); ok {
					if v.WatchCountries, err = reader.Countries(ctx, receiver); err != nil {
						displayError(503, "storage", "Country settings unavailable")
						return
					}
				}
			}
			f.Dataset = receiver
			if !slices.Contains(v.Datasets, receiver) {
				page.Execute(w, v)
				return
			}
		}
		if v.Viewer {
			v.Datasets = []string{receiver}
		}
		if f.Dataset == "" {
			if len(v.Datasets) == 0 {
				page.Execute(w, v)
				return
			}
			f.Dataset = v.Datasets[0]
		}
		v.Dataset = f.Dataset
		v.Inputs = map[string]string{}
		for _, key := range []string{"scope", "client", "country", "domain", "service", "protocol", "direction", "q", "category"} {
			v.Inputs[key] = q.Get(key)
		}
		q.Set("dataset", f.Dataset)
		v.Query = q
		if v.Receiver && f.From == nil && f.To == nil {
			v.Rolling = true
			from := h.now().UTC().Add(-time.Minute)
			f.From = &from
		}
		v.From = q.Get("from")
		v.To = q.Get("to")
		if v.To != "" {
			v.Refresh = 0
		}
	}
	panel := r.Header.Get("X-Wirehound-Panel")
	if html && v.Receiver && v.Rolling && (panel == "" || panel == "inbox") && r.Header.Get("X-Wirehound-Inbox") != "history" &&
		(r.Header.Get("X-Wirehound-Offset") == "" || r.Header.Get("X-Wirehound-Offset") == "0") && f == (model.Filter{Dataset: v.Dataset, From: f.From}) {
		if reader, ok := h.data.(interface {
			ProviderChanges(time.Time) []model.ProviderChange
		}); ok {
			v.ProviderChanges = reader.ProviderChanges(h.now())
		}
	}
	if html && panel != "" {
		var s model.Summary
		var err error
		switch panel {
		case "investigation":
			reader, ok := h.data.(interface {
				Investigation(context.Context, model.Filter) (model.Summary, error)
			})
			if !ok || !v.Receiver {
				fail(w, 400, "investigation", "Live dataset required.")
				return
			}
			// Bound each request, and return an exclusive continuation so the
			// browser can fill the latest 100 without holding one long snapshot.
			since := f.From
			if f.From != nil && f.To != nil && f.To.Sub(*f.From) > time.Minute {
				span := 15 * time.Minute
				if _, e := netip.ParseAddr(f.Search); e == nil {
					span = 30 * time.Minute
				}
				if minutes, err := strconv.Atoi(r.Header.Get("X-Wirehound-Span")); err == nil && minutes > 0 && minutes < 15 {
					span = time.Duration(minutes) * time.Minute
				}
				if f.To.Sub(*f.From) > span {
					start := f.To.Add(-span)
					f.From = &start

				}
			}
			s, err = reader.Investigation(ctx, f)
			if err == nil && since != nil && since != f.From && s.PreviousNS != nil && *s.PreviousNS >= since.UnixNano() {
				before := time.Unix(0, *s.PreviousNS).UTC().Truncate(time.Millisecond).Add(time.Millisecond)
				if before.After(*f.From) {
					before = *f.From
				}
				w.Header().Set("X-Wirehound-Before", before.Format(time.RFC3339Nano))
			}
			if errors.Is(err, model.ErrExpired) {
				fail(w, 410, "expired", "Selected history expired.")
				return
			}
		case "inbox":
			reader, ok := h.data.(interface {
				AlertInbox(context.Context, model.Filter, bool, bool, int) (model.Summary, error)
			})
			v.Archive = r.Header.Get("X-Wirehound-Inbox") == "history"
			if raw := r.Header.Get("X-Wirehound-Offset"); raw != "" {
				v.Offset, err = strconv.Atoi(raw)
			}
			if !ok || err != nil || v.Offset < 0 || v.Offset > 100000 || v.Offset%100 != 0 {
				fail(w, 400, "inbox", "Invalid page.")
				return
			}
			s, err = reader.AlertInbox(ctx, f, v.Rolling, v.Archive, v.Offset)
		case "rankings":
			title := r.Header.Get("X-Wirehound-Title")
			if title == "Peers" {
				title = "Remote peers"
			}
			reader, ok := h.data.(interface {
				UsagePanel(context.Context, model.Filter, string) (model.Summary, error)
			})
			if !ok || !slices.Contains([]string{"Devices", "Remote peers", "Protocols", "Domains", "Locations", "Services", "Categories"}, title) {
				fail(w, 400, "usage", "Invalid ranking.")
				return
			}
			if history, ok := h.data.(interface {
				Inspector(context.Context, model.LocalQuery, string, time.Time) (model.InspectorHistory, error)
			}); ok && v.Receiver && f.From != nil && f.To != nil && f.To.Sub(*f.From) >= time.Minute && f.To.Sub(*f.From) <= 30*24*time.Hour && f.To.Sub(*f.From)%time.Minute == 0 {
				r, e := history.Inspector(ctx, model.LocalQuery{Filter: f}, title, h.now().UTC())
				if e == nil && r.Pending {
					w.WriteHeader(202)
					return
				}
				if e != nil || r.Report == nil {
					fail(w, 503, "ranking", "Retry shortly.")
					return
				}
				s = *r.Report
				if r.Compact && (title == "Protocols" || title == "Categories") {
					w.Header().Set("X-Wirehound-Detail", "compact")
				}
			} else {
				s, err = reader.UsagePanel(ctx, f, title)
			}
		case "compare":
			reader, ok := h.data.(interface {
				Compare(context.Context, string, time.Time, time.Time) ([2]model.InspectorHistory, error)
			})
			plain := f
			plain.From, plain.To = nil, nil
			if !ok || !v.Receiver || plain != (model.Filter{Dataset: h.settings.ReceiverDataset}) || f.From == nil || f.To == nil || f.To.Sub(*f.From) > 7*24*time.Hour || f.To.Sub(*f.From)%time.Minute != 0 || f.From.Second() != 0 || f.From.Nanosecond() != 0 || f.To.After(h.now().Add(time.Minute)) {
				fail(w, 400, "compare", "Choose an unfiltered minute-aligned period of up to one week.")
				return
			}
			pair, e := reader.Compare(ctx, f.Dataset, *f.From, *f.To)
			if e != nil {
				fail(w, 503, "compare", "Comparison unavailable.")
				return
			}
			reply(w, 200, pair)
			return
		case "storage":
			reader, ok := h.data.(interface {
				HistoryStats(context.Context, string) (model.HistoryStats, error)
			})
			if !ok || !v.Receiver {
				fail(w, 400, "storage", "History unavailable.")
				return
			}
			stats, e := reader.HistoryStats(ctx, f.Dataset)
			if e != nil {
				fail(w, 503, "storage", "History unavailable.")
				return
			}
			if h.settings.EVEStatus != nil {
				stats.ExternalIDS = h.settings.EVEStatus()
			}
			reply(w, 200, stats)
			return
		default:
			fail(w, 400, "panel", "Unknown panel.")
			return
		}
		if err != nil {
			fail(w, 503, "panel", "Retry shortly.")
			return
		}
		if panel == "investigation" {
			h.markReputation(&s)
		}
		if len(s.Trace) > 0 {
			v.traceNames = h.sharedDevices(f.Dataset)
		}
		v.Result = &s
		var buf bytes.Buffer
		if err = page.ExecuteTemplate(&buf, panel, v); err != nil {
			fail(w, 500, "panel", "Panel unavailable.")
			return
		}
		tag := fmt.Sprintf("\"%x\"", sha256.Sum256(buf.Bytes()))
		w.Header().Set("Vary", "X-Wirehound-Panel, X-Wirehound-Title, X-Wirehound-Inbox, X-Wirehound-Offset")
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(buf.Bytes())
		return
	}
	summary := h.data.Summary
	if reader, ok := h.data.(interface {
		RollingSummary(context.Context, model.Filter) (model.Summary, error)
	}); ok && v.Rolling {
		summary = reader.RollingSummary
	}
	var s model.Summary
	plain := f
	plain.From, plain.To = nil, nil
	if reader, ok := h.data.(interface {
		Inspector(context.Context, model.LocalQuery, string, time.Time) (model.InspectorHistory, error)
	}); ok && html && v.Receiver && v.MonitorInterface != "" && (h.settings.History.Rollup == 1 || (config.Router && h.settings.History.Rollup == 5)) && f.From != nil && f.To != nil && f.To.Sub(*f.From) >= time.Hour && f.To.Sub(*f.From) <= 30*24*time.Hour && f.To.Sub(*f.From)%time.Minute == 0 && plain == (model.Filter{Dataset: f.Dataset}) {
		r, e := reader.Inspector(ctx, model.LocalQuery{Filter: f}, "window", h.now().UTC())
		if e == nil && r.Pending {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(202)
			fmt.Fprintf(w, `<!doctype html><meta name="viewport" content="width=device-width"><meta http-equiv="refresh" content="1"><link rel="stylesheet" href="/style.css"><main><h2>Reading saved traffic</h2><progress value="%d" max="%d"></progress><p>%d of %d minutes checked</p><a href="/">Return to live traffic</a></main>`, r.ScannedMinutes, r.WindowMinutes, r.ScannedMinutes, r.WindowMinutes)
			return
		}
		if e != nil || r.Report == nil {
			displayError(503, "storage", "Unable to read retained history.")
			return
		}
		s = *r.Report
		s.AdCheck = r.AdCheck
		if r.MissingDetail || r.ObservedMinutes < r.WindowMinutes {
			v.AdSampleNote = "Some minutes lack readings or detail"
		} else if r.Limited {
			v.AdSampleNote = "Limited site or peer detail"
		}
		if r.MissingDetail {
			s.Coverage = "Partial · older detail expired"
		}
		if r.Limited {
			s.Coverage += " · limited ranking"
		}
	} else {
		s, err = summary(ctx, f)
	}
	if errors.Is(err, model.ErrExpired) {
		displayError(410, "expired", "Selected history expired.")
		return
	}
	if errors.Is(err, model.ErrDataset) {
		displayError(404, "dataset", "Dataset not found. Select an imported dataset.")
		return
	}
	if err != nil {
		displayError(503, "storage", "Storage unavailable. Check the database or shorten the interval.")
		return
	}
	if !html {
		if r.URL.Path == "/api/v1/report" {
			reply(w, 200, s)
			return
		}
		if r.URL.Path == "/api/v1/usage" {
			reply(w, 200, s.Rankings)
			return
		}
		reply(w, 200, s.Overview)
		return
	}
	if reader, ok := h.data.(evidence); ok && v.InspectAccess {
		v.Selection.Filter = f
		v.Inspect, err = reader.Inspect(ctx, v.Selection)
		if err != nil {
			displayError(503, "storage", "Packet index unavailable.")
			return
		}
	}
	h.markReputation(&s)
	var health source.FeedStats
	if json.Unmarshal([]byte(s.Diagnostics), &health) == nil {
		if v.MonitorInterface != "" {
			v.visibility(health)
		}
		if !health.Last.IsZero() {
			v.LastTraffic = health.Last.UTC().Format(time.RFC3339)
		}
	}
	if v.LANRules {
		if reader, ok := h.data.(interface {
			LocalRules(context.Context, string) (string, error)
		}); ok {
			if saved, e := reader.LocalRules(ctx, v.Dataset); e == nil && saved != "" {
				v.Privacy = saved
			}
		}
	}
	if v.MonitorInterface != "" && v.PacketRuleStatus != "" {
		var stats struct{ SignatureMatches, SignatureSkipped, SignatureDrops, StreamLimited, KernelDrops, QueueDrops int }
		if json.Unmarshal([]byte(s.Diagnostics), &stats) == nil {
			v.PacketCoverage = fmt.Sprintf("%s · latest feed totals · %d matches · %d frames skipped · %d alerts dropped · %d stream limits · %d capture or queue drops", v.PacketRuleStatus, stats.SignatureMatches, stats.SignatureSkipped, stats.SignatureDrops, stats.StreamLimited, stats.KernelDrops+stats.QueueDrops)
		}
	}
	if !v.Rolling && r.Header.Get("X-Wirehound-Trend") != "1" {
		if reader, ok := h.data.(interface {
			AlertInbox(context.Context, model.Filter, bool, bool, int) (model.Summary, error)
		}); ok {
			inbox, e := reader.AlertInbox(ctx, f, false, false, 0)
			if e != nil {
				displayError(503, "storage", "Alert inbox unavailable.")
				return
			}
			s.Alerts, s.Reviews, s.AlertKeys, s.Findings = inbox.Alerts, inbox.Reviews, inbox.AlertKeys, inbox.Findings
		}
	}
	if len(s.Trace) > 0 {
		v.traceNames = h.sharedDevices(f.Dataset)
	}
	if v.Receiver {
		v.Ads = s.AdCheck.AdContacts
		v.AdCheckedBytes = s.AdCheck.AdCheckedBytes
		v.nameContext(s.AdCheck, s.Total)
	}
	if reader, ok := h.data.(interface {
		AdSample([]model.Rank) (*model.AdContacts, string)
	}); ok && v.AdCheckedBytes == "" && v.Receiver {
		for _, ranking := range s.Rankings {
			if ranking.Title == "Domains" {
				v.Ads, v.AdCheckedBytes = reader.AdSample(ranking.Rows)
				v.AdSampleNote = "Leading domains only"
				break
			}
		}
	}
	if v.AdBase == "" && s.AdCheck.WireGuardBytes == "" {
		v.AdBase = s.Total // Legacy sources may lack tunnel detail.
	}
	if v.AdCheckedBytes != "" && v.AdBase != "0" && v.AdBase != "" {
		v.AdCoverage = byteShare(v.AdCheckedBytes, v.AdBase)
	}
	v.Result = &s
	var output bytes.Buffer
	if err = page.Execute(&output, v); err != nil {
		fail(w, 500, "template", "Could not render the dashboard.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(output.Bytes())
}

func (h *server) markReputation(s *model.Summary) {
	feed := h.reputation.current.Load()
	for i, line := range s.Activity {
		if feed.matches(line.Link) {
			s.Activity[i].Detail += " · Spamhaus DROP match · " + feed.status()
		}
	}
}

func (v view) Link(pairs ...any) string {
	q := url.Values{}
	for k, vals := range v.Query {
		if vals[0] != "" {
			q.Set(k, vals[0])
		}
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i] != "" {
			q.Set(fmt.Sprint(pairs[i]), fmt.Sprint(pairs[i+1]))
		}
	}
	return "/?" + q.Encode()
}

func transferSize(n uint64) string {
	if n == 0 {
		return "no increase"
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB", "EB"}
	i := 0
	size := float64(n)
	for size >= 1000 && i < len(units)-1 {
		size /= 1000
		i++
	}
	return fmt.Sprintf("%.3g %s", size, units[i])
}

func (v *view) visibility(s source.FeedStats) {
	a := s.Offload
	v.CaptureDetail = fmt.Sprintf("%s frames seen · %d missed by capture · %d missed by the queue since startup", number(strconv.Itoa(s.Datagrams)), s.KernelDrops, s.QueueDrops)
	switch a.State {
	case "unavailable":
		v.CounterDetail = "Router counters unavailable. Only traffic reaching this interface can be measured."
	case "warming":
		v.CounterDetail = "Waiting for router counters."
	case "limited":
		v.CaptureWarning = "Router counters incomplete"
		v.CounterDetail = "The connection list could not be read within limits. Packet monitoring continues."
	case "ecm":
		v.CaptureWarning = "Acceleration may hide traffic"
		v.CounterDetail = "Router acceleration is loaded. Transfers can bypass monitoring even when capture misses are zero."
	case "idle":
		v.CounterDetail = "No accelerated connections reported. Some routers do not expose them."
	case "active":
		v.CaptureWarning = "Acceleration may hide traffic"
		v.CounterDetail = fmt.Sprintf("%d hardware · %d software accelerated connections", a.Hardware, a.Software)
		if a.Missing > 0 {
			v.CounterDetail += fmt.Sprintf(" · %d without byte counters", a.Missing)
		}
		if a.Compared == 0 && a.Upload == 0 && a.Download == 0 {
			v.CounterDetail += " · No comparable readings yet"
		}
	}
	if a.Upload != 0 || a.Download != 0 {
		v.CounterDetail += fmt.Sprintf(". Accelerated traffic seen since startup ↓ %s · ↑ %s. Only changes between readings. Shown separately to avoid counting traffic twice.", transferSize(a.Download), transferSize(a.Upload))
	}
	if s.KernelDrops > 0 || s.QueueDrops > 0 {
		v.CaptureWarning = "Monitoring missed some packets"
	}
	if a.Gap {
		v.CaptureWarning = "Router counters exceed captured traffic"
	}
}

func (v view) TraceName(scope, address string) string {
	return v.traceNames[model.AddressKey(v.Dataset, scope, address)].Name
}
