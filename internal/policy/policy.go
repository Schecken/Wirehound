// Package policy evaluates ordered, scoped observations using event time only.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"os"
	"strings"
	"time"
	_ "time/tzdata"
)

type Rule struct {
	ID, Kind, Scope, Device, Tag, Value                                 string
	Revision, Severity, WindowMinutes, CooldownMinutes, LearningMinutes int
	Threshold                                                           uint64
	Enabled                                                             bool
	Routes                                                              []string
}
type Route struct {
	ID, Channel, URL, TokenEnv, Zone, Mode, Category, Device, Tag string
	QuietStart, QuietEnd, MinimumSeverity                         int
	Urgent, Recovery                                              bool
}
type Config struct {
	Rules  []Rule
	Routes []Route
}

func Load(path string) (Config, error) {
	var c Config
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return c, errors.New("policy must be a regular file up to 64 KiB")
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return c, errors.New("cannot read bounded policy")
	}
	return Parse(b)
}
func Parse(b []byte) (Config, error) {
	var c Config
	if len(b) > 65536 {
		return c, errors.New("policy exceeds 64 KiB")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return c, errors.New("invalid policy JSON")
	}
	return c, c.Validate()
}
func (c Config) Validate() error {
	bad := errors.New("invalid or duplicate rule, route, timezone, window or selector")
	if len(c.Rules) > 32 || len(c.Routes) > 16 {
		return bad
	}
	ids := map[string]bool{}
	routes := map[string]bool{}
	for _, r := range c.Routes {
		if r.MinimumSeverity < 0 || r.MinimumSeverity > 5 || r.ID == "" || len(r.ID) > 64 || routes[r.ID] || r.Channel != "webhook" && r.Channel != "matrix" && r.Channel != "ntfy" || r.Mode != "digest" && r.Mode != "immediate" || r.QuietStart < 0 || r.QuietStart > 23 || r.QuietEnd < 0 || r.QuietEnd > 23 {
			return bad
		}
		if _, e := time.LoadLocation(r.Zone); e != nil {
			return bad
		}
		routes[r.ID] = true
	}
	for _, r := range c.Rules {
		if r.ID == "" || len(r.ID) > 64 || ids[r.ID] || r.Revision < 1 || r.Severity < 1 || r.Severity > 5 || r.WindowMinutes < 1 || r.WindowMinutes > 1440 || r.CooldownMinutes < 0 || r.CooldownMinutes > 525600 || r.LearningMinutes < 0 || r.LearningMinutes > 525600 || len(r.Routes) > 16 {
			return bad
		}
		ids[r.ID] = true
		seen := map[string]bool{}
		for _, id := range r.Routes {
			if seen[id] {
				return bad
			}
			seen[id] = true
			if !routes[id] {
				return bad
			}
		}
		switch r.Kind {
		case "signature", "local-only":
		case "tracker", "cleartext":
			if r.Value == "" {
				return bad
			}
		case "resolver":
			if _, e := netip.ParseAddr(r.Value); e != nil {
				return bad
			}
		case "new-service", "new-device":
			if r.LearningMinutes == 0 {
				return bad
			}
		case "upload":
			if r.Threshold == 0 {
				return bad
			}
		default:
			return bad
		}
	}
	return nil
}

type Event struct {
	ID, Source, Scope, Device, Address, Peer, Tag, Service, Domain, Protocol, Direction, Bytes, Signature, Action, Verdict string
	At                                                                                                                     int64
	Port                                                                                                                   int
	Partial                                                                                                                bool
}
type Result struct {
	Match, Insufficient bool
	Reason              string
}
type state struct {
	seen  map[string]bool
	first int64

	sum     big.Int
	samples []Event
}
type Engine struct{ states map[string]*state }

func (e *Engine) Evaluate(r Rule, v Event) Result {
	if !r.Enabled || r.Scope != "" && r.Scope != v.Scope || r.Device != "" && r.Device != v.Device || (r.Kind == "signature") != (v.Signature != "") {
		return Result{}
	}
	yes := func(m bool, reason string) Result { return Result{Match: m, Reason: reason} }
	missing := func(reason string) Result { return Result{Insufficient: true, Reason: reason} }
	if r.Tag != "" {
		if v.Tag == "" {
			return missing("device tag unavailable")
		}
		if r.Tag != v.Tag {
			return Result{}
		}
	}
	switch r.Kind {
	case "signature":
		return yes(true, "security signature · "+v.Signature)
	case "local-only":
		if v.Direction != "upload" {
			return Result{}
		}
		if v.Tag == "" {
			return missing("device tag unavailable")
		}
		return yes(v.Tag == "local-only", "local-only device contacted an external peer")
	case "tracker":
		if v.Domain == "" || v.Domain == "Unknown" {
			return missing("no unambiguous domain")
		}
		name, suffix := strings.ToLower(v.Domain), strings.ToLower(r.Value)
		return yes(name == suffix || strings.HasSuffix(name, "."+suffix), "domain matches tracker suffix")
	case "resolver":
		if v.Direction != "upload" {
			return Result{}
		}
		if v.Port < 0 {
			return missing("resolver port unavailable")
		}
		return yes(v.Port == 53 && v.Peer != r.Value, "unexpected resolver on port 53")
	case "cleartext":
		if v.Service == "Unknown" || v.Service == "" {
			return missing("no service classification")
		}
		return yes(strings.EqualFold(v.Service, r.Value), "disallowed cleartext service")
	}
	if v.Partial {
		return missing("incomplete source coverage")
	}
	if e.states == nil {
		e.states = map[string]*state{}
	}
	key := r.ID + "\x00" + v.Scope
	if r.Kind == "upload" {
		key += "\x00" + v.Device
	}
	s := e.states[key]
	if s == nil {
		s = &state{seen: map[string]bool{}, first: v.At}
		e.states[key] = s
	}
	if r.Kind == "upload" {
		if v.Direction != "upload" {
			return Result{}
		}
		cutoff := v.At - int64(time.Duration(r.WindowMinutes)*time.Minute)
		var n big.Int
		for len(s.samples) > 0 && s.samples[0].At <= cutoff {
			n.SetString(s.samples[0].Bytes, 10)
			s.sum.Sub(&s.sum, &n)
			s.samples = s.samples[1:]
		}
		if _, ok := n.SetString(v.Bytes, 10); !ok {
			return missing("no byte measurement")
		}
		s.sum.Add(&s.sum, &n)
		s.samples = append(s.samples, Event{At: v.At, Bytes: v.Bytes})
		return yes(s.sum.Cmp(n.SetUint64(r.Threshold)) >= 0, "upload window reached threshold")
	}
	identity := v.Device
	if r.Kind == "new-service" {
		if v.Service == "Unknown" || v.Service == "" {
			return missing("service unknown")
		}
		identity += "\x00" + v.Service
	}
	known := s.seen[identity]
	s.seen[identity] = true
	if v.At-s.first < int64(time.Duration(r.LearningMinutes)*time.Minute) {
		return missing("learning period incomplete")
	}
	return yes(!known, "first observation after learning")
}

// Due uses local wall hours, including skipped or repeated hours at DST changes.
func (r Route) Due(at time.Time, severity int) time.Time {
	zone, _ := time.LoadLocation(r.Zone)
	local := at.In(zone)
	if r.Mode == "digest" {
		y, m, d := local.Date()
		local = time.Date(y, m, d+1, 0, 0, 0, 0, zone)
	}
	if r.QuietStart == r.QuietEnd || r.Urgent && severity == 5 && r.Mode == "immediate" {
		return local
	}
	for i := 0; i < 27*60; i++ {
		h := local.Hour()
		quiet := h >= r.QuietStart && h < r.QuietEnd
		if r.QuietStart > r.QuietEnd {
			quiet = h >= r.QuietStart || h < r.QuietEnd
		}
		if !quiet {
			break
		}
		local = local.Truncate(time.Minute).Add(time.Minute)
	}
	return local
}

type Preview struct {
	Matches, Insufficient, Findings, Immediate, Digests, DigestEvents, Suppressed, Replayed int
	Reasons                                                                                 map[string]int
	DryRun, Offline                                                                         bool
}
