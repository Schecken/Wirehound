package passive

import (
	"errors"
	"strings"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/resolver"
)

// Applications belongs to one plugin activation. Only the monitor goroutine
// touches the flow cache. Switching the plugin off drops that cache too.
type Applications struct {
	dnsSessions     map[webKey]sessionName
	udpNames        map[webKey]sessionName
	dnsOrigins      map[key]*entry
	dnsSweep        time.Time
	pending         map[fragmentKey]fragment
	sweepAt         time.Time
	Database        *appdb.DB
	Resolver        *resolver.Feed
	FeedUnavailable bool
	rules           map[string][2]string
	flows           map[webKey]quicFlow
	next            time.Time
	budget          int
}

func NewSessions() *Applications {
	return &Applications{dnsSessions: make(map[webKey]sessionName), rules: make(map[string][2]string), flows: make(map[webKey]quicFlow)}
}
func NewApplications(raw []byte) (*Applications, error) {
	a := NewSessions()
	bad := errors.New("invalid application rules")
	if len(raw) > 64<<10 {
		return nil, bad
	}
	for _, row := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Split(row, "\t")
		if len(f) != 3 || f[0] == "" || len(f[0]) > 48 || f[1] == "" || len(f[1]) > 32 || len(strings.Fields(f[2])) == 0 {
			return nil, bad
		}
		for _, d := range strings.Fields(f[2]) {
			if clean(d) != d || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") || a.rules[d][0] != "" || len(a.rules) >= 2048 {
				return nil, bad
			}
			a.rules[d] = [2]string{f[0], f[1]}
		}
	}
	return a, nil
}

func (a *Applications) Resolve(host string) (appdb.Rule, string) {
	var match appdb.Rule
	if a.Database != nil {
		var custom bool
		match, custom = a.Database.Match(host)
		if custom {
			return match, "Local rule"
		}
	}
	for d := host; d != ""; {
		rule, ok := a.rules[d]
		if !ok {
			rule, ok = additionalDomains[d]
		}
		if ok {
			if len(match.Domain) > len(d) && match.Service != rule[0] {
				return match, "Community"
			}
			return appdb.Rule{Domain: d, Service: rule[0], Category: rule[1]}, "Wirehound"
		}
		_, d, _ = strings.Cut(d, ".")
	}
	if match.Service != "" {
		return match, "Community"
	}
	return match, "No application match"
}
func (a *Applications) classify(l *Labels) string {
	r, src := a.Resolve(l.Domain)
	if r.Service != "" {
		l.Service = r.Service
		if src == "Local rule" {
			l.Reason += " App override"
		} else {
			l.Reason += " App match"
		}
		return r.Category
	}
	return ""
}

// Supplemental application-specific suffixes remain available to existing
// signed catalogs. Never map a shared hosting or CDN suffix to a tenant.
var additionalDomains = map[string][2]string{
	"traccar.org": {"Traccar", "Tracking"}, "roborock.com": {"Roborock", "Smart home"},
	"plex.direct": {"Plex", "Streaming"}, "plex.tv": {"Plex", "Streaming"}, "plexapp.com": {"Plex", "Streaming"},
	"videodelivery.net": {"Cloudflare Stream", "Streaming"}, "ttvnw.net": {"Twitch", "Streaming"},
	"nflxvideo.net": {"Netflix", "Streaming"}, "googlevideo.com": {"YouTube", "Streaming"},
	"ytimg.com": {"YouTube", "Streaming"}, "steamcontent.com": {"Steam", "Gaming"},
	"xboxlive.com": {"Xbox", "Gaming"}, "playstation.net": {"PlayStation", "Gaming"},
	"steamstatic.com": {"Steam", "Gaming"}, "epicgames.com": {"Epic Games", "Gaming"},
	"icloud-content.com": {"iCloud", "Storage"}, "onedrive.live.com": {"OneDrive", "Storage"},
	"windowsupdate.com": {"Windows Update", "Updates"}, "swcdn.apple.com": {"Apple software updates", "Updates"},
	"teams.microsoft.com": {"Microsoft Teams", "Meetings"}, "signal.org": {"Signal", "Messaging"},
	"whatsapp.net": {"WhatsApp", "Messaging"}, "whatsapp.com": {"WhatsApp", "Messaging"},

	"oaistatic.com": {"ChatGPT", "AI"}, "oaiusercontent.com": {"ChatGPT", "AI"},
	"anthropic.com": {"Anthropic", "AI"}, "claudeusercontent.com": {"Claude", "AI"},
	"music.apple.com": {"Apple Music", "Music"}, "audio-ak-spotify-com.akamaized.net": {"Spotify", "Music"},
	"spotifycdn.net": {"Spotify", "Music"}, "deezer.com": {"Deezer", "Music"},
	"dzcdn.net": {"Deezer", "Music"}, "tidal.com": {"Tidal", "Music"},
	"crunchyroll.com": {"Crunchyroll", "Streaming"}, "crunchyrollcdn.com": {"Crunchyroll", "Streaming"},
	"vimeocdn.com": {"Vimeo", "Streaming"}, "dssott.com": {"Disney streaming", "Streaming"},
	"tiktokcdn-us.com": {"TikTok", "Social"}, "redditmedia.com": {"Reddit", "Social"},
	"redd.it": {"Reddit", "Social"}, "cdninstagram.com": {"Instagram", "Social"},
	"discordcdn.com": {"Discord", "Messaging"}, "slack-edge.com": {"Slack", "Messaging"},
	"zoomcdn.net": {"Zoom", "Meetings"}, "webex.com": {"Webex", "Meetings"},
	"dropboxusercontent.com": {"Dropbox", "Storage"}, "backblazeb2.com": {"Backblaze B2", "Storage"},
	"packages.microsoft.com": {"Microsoft packages", "Updates"}, "download.windowsupdate.com": {"Windows Update", "Updates"},
	"archive.ubuntu.com": {"Ubuntu packages", "Updates"}, "security.ubuntu.com": {"Ubuntu security", "Updates"},
	"deb.debian.org": {"Debian packages", "Updates"}, "pkg.freebsd.org": {"FreeBSD packages", "Updates"},
	"pkg.opnsense.org": {"OPNsense packages", "Updates"}, "download.proxmox.com": {"Proxmox packages", "Updates"},
	"pypi.org": {"PyPI", "Development"}, "pythonhosted.org": {"PyPI", "Development"},
	"ghcr.io": {"GitHub Container Registry", "Development"}, "proxy.golang.org": {"Go modules", "Development"},
	"sum.golang.org": {"Go checksum database", "Development"}, "registry.yarnpkg.com": {"Yarn", "Development"},
	"steamcdn-a.akamaihd.net": {"Steam", "Gaming"}, "xboxservices.com": {"Xbox Live", "Gaming"},
}

type sessionName struct {
	origin *entry
	until  time.Time
	reason string
}

const (
	maxTCPNames = 4096
	maxUDPNames = 1024
)

// Each session keeps its own port pair and expiry. The shared origin only
// revokes hints: if a conflicting DNS answer comes and goes while a socket
// is quiet, it must not regain the old name. No scans on the DNS hot path.
func (a *Applications) rememberName(cache map[webKey]sessionName, id webKey, name, reason string, until time.Time) {
	if a.dnsOrigins == nil {
		a.dnsOrigins = make(map[key]*entry)
	}
	origin := a.dnsOrigins[id.key]
	if origin == nil || origin.name != name {
		if origin == nil && len(a.dnsOrigins) >= maxTCPNames+maxUDPNames {
			return
		}
		origin = &entry{name, until}
		a.dnsOrigins[id.key] = origin
	}
	if until.After(origin.until) {
		origin.until = until
	}
	cache[id] = sessionName{origin, until, reason}
}

func (a *Applications) continueName(l *Labels, cache map[webKey]sessionName, id webKey, t time.Time, lifetime time.Duration, suffix string, ambiguous bool) {
	v, ok := cache[id]
	if !ok {
		return
	}
	remaining := v.until.Sub(t)
	if remaining <= 0 {
		delete(cache, id)
		return
	}
	if ambiguous || v.origin == nil || v.origin != a.dnsOrigins[id.key] || l.Domain != "" && l.Domain != v.origin.name {
		// Keep the occupied tuple until its existing deadline. Forgetting
		// it would let a fresh, unrelated address lookup name this socket.
		if v.origin != nil {
			v.origin = nil
			cache[id] = v
		}
		l.Domain = ""
		l.Reason = strings.Replace(l.Reason, " DNS answer", "", 1)
		l.Reason = strings.Replace(l.Reason, " Pi-hole · DNS association", "", 1)
		return
	}
	if l.Domain == "" {
		l.Domain = v.origin.name
		l.Reason += v.reason + suffix
	}
	if remaining < lifetime/2 {
		a.rememberName(cache, id, v.origin.name, v.reason, t.Add(lifetime))
	}
}

// Bind a DNS hint only on the outbound SYN. Renew it while that same scoped
// connection is active, without extending the DNS record for other sockets.
func (a *Applications) sessionDNS(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time, ambiguous bool) {
	const lifetime = 4 * time.Minute
	if down {
		src, dst = dst, src
	}
	if len(b) < 20 || dst != 443 && dst != 8443 && dst != 80 && dst != 8080 && dst != 853 && dst != 993 && dst != 465 && dst != 8883 {
		return
	}
	a.sweepNames(t)
	id := webKey{k, src, dst}
	if v, ok := a.dnsSessions[id]; ok && v.until.Sub(t) > lifetime {
		return
	}
	if b[13]&4 != 0 || strings.Contains(l.Reason, " SNI") || strings.Contains(l.Reason, " HTTP Host") || strings.Contains(l.Reason, " EVE hostname") {
		delete(a.dnsSessions, id)
		return
	}
	if !down && b[13]&0x12 == 2 {
		delete(a.dnsSessions, id)
		if !ambiguous && l.Domain != "" && len(a.dnsSessions) < maxTCPNames {
			reason := " DNS answer"
			if strings.Contains(l.Reason, "Pi-hole") {
				reason = " Pi-hole · DNS association"
			}
			a.rememberName(a.dnsSessions, id, l.Domain, reason, t.Add(lifetime))
		}
		return
	}
	if b[13]&1 != 0 {
		defer delete(a.dnsSessions, id)
	}
	a.continueName(l, a.dnsSessions, id, t, lifetime, " · active TCP", ambiguous)
}

// Keep a DNS hint on the same active UDP/443 tuple only. A new Initial,
// ambiguous DNS reply or explicit server name supersedes it. An outbound
// Handshake or 0-RTT packet on an existing connection is not an Initial.
func (a *Applications) udpDNS(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time, ambiguous bool) {
	const lifetime = 30 * time.Second
	if down {
		src, dst = dst, src
	}
	if dst != 443 {
		return
	}
	id := webKey{k, src, dst}
	if v, ok := a.udpNames[id]; ok && v.until.Sub(t) > lifetime {
		return
	}
	if strings.Contains(l.Reason, "QUIC SNI") {
		delete(a.udpNames, id)
		return
	}
	if len(b) < 9 || b[8]&0x40 == 0 {
		return
	}
	a.sweepNames(t)
	if !down && QUICInitial(b[8:]) {
		delete(a.udpNames, id)
		// The marker can clear a stale hint. Only a complete, supported
		// Initial with an independent DNS match can establish a new one.
		if !ambiguous && l.Domain != "" && len(a.udpNames) < maxUDPNames && completeInitial(b) {
			if a.udpNames == nil {
				a.udpNames = make(map[webKey]sessionName)
			}
			reason := " DNS association"
			if strings.Contains(l.Reason, "Pi-hole") {
				reason = " Pi-hole · DNS association"
			}
			a.rememberName(a.udpNames, id, l.Domain, reason, t.Add(lifetime))
		}
		return
	}
	a.continueName(l, a.udpNames, id, t, lifetime, " · active UDP", ambiguous)
}

func (a *Applications) sweepNames(t time.Time) {
	if !t.Before(a.dnsSweep) {
		for k, v := range a.dnsOrigins {
			if !t.Before(v.until) {
				delete(a.dnsOrigins, k)
			}
		}
		for id, v := range a.dnsSessions {
			if !t.Before(v.until) {
				delete(a.dnsSessions, id)
			}
		}
		for id, v := range a.udpNames {
			if !t.Before(v.until) {
				delete(a.udpNames, id)
			}
		}
		a.dnsSweep = t.Add(time.Minute)
	}
}
