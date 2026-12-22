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
	dnsSweep        time.Time
	pending         map[fragmentKey]fragment
	sweepAt         time.Time
	Database        *appdb.DB
	Resolver        *resolver.Feed
	FeedUnavailable bool
	rules           map[string][2]string
	flows           map[webKey]entry
	next            time.Time
	budget          int
}

func NewSessions() *Applications {
	return &Applications{dnsSessions: make(map[webKey]sessionName), rules: make(map[string][2]string), flows: make(map[webKey]entry)}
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
	entry
	reason string
}

// Bind a DNS hint only on the outbound SYN. Renew it while that same scoped
// connection is active, without extending the DNS record for other sockets.
func (a *Applications) sessionDNS(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time) {
	if down {
		src, dst = dst, src
	}
	if len(b) < 20 || dst != 443 && dst != 8443 && dst != 80 && dst != 8080 && dst != 853 && dst != 993 && dst != 465 && dst != 8883 {
		return
	}
	a.sweepNames(t)
	id := webKey{k, src, dst}
	if b[13]&4 != 0 || strings.Contains(l.Reason, " SNI") || strings.Contains(l.Reason, " HTTP Host") || strings.Contains(l.Reason, " EVE hostname") {
		delete(a.dnsSessions, id)
		return
	}
	if !down && b[13]&0x12 == 2 {
		delete(a.dnsSessions, id)
		if l.Domain != "" && len(a.dnsSessions) < 4096 {
			reason := " DNS answer"
			if strings.Contains(l.Reason, "Pi-hole") {
				reason = " Pi-hole · DNS association"
			}
			a.dnsSessions[id] = sessionName{entry{l.Domain, t.Add(4 * time.Minute)}, reason}
		}
		return
	}
	if b[13]&1 != 0 {
		defer delete(a.dnsSessions, id)
	}
	if v := a.dnsSessions[id]; t.Before(v.until) {
		if l.Domain != "" && l.Domain != v.name {
			delete(a.dnsSessions, id)
			return
		}
		if l.Domain == "" {
			l.Domain = v.name
			l.Reason += v.reason + " · active TCP"
		}
		if v.until.Sub(t) < 2*time.Minute {
			v.until = t.Add(4 * time.Minute)
			a.dnsSessions[id] = v
		}
	}
}

// Keep a DNS hint on the same active UDP/443 tuple only. A new long
// header, ambiguous DNS reply or explicit server name supersedes it.
func (a *Applications) udpDNS(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time, ambiguous bool) {
	if down {
		src, dst = dst, src
	}
	if dst != 443 || len(b) < 9 || b[8]&0x40 == 0 {
		return
	}
	a.sweepNames(t)
	id := webKey{k, src, dst}
	if ambiguous || strings.Contains(l.Reason, "QUIC SNI") {
		delete(a.udpNames, id)
		return
	}
	if !down && b[8]&0x80 != 0 {
		delete(a.udpNames, id)
		if l.Domain != "" && len(a.udpNames) < 1024 {
			if a.udpNames == nil {
				a.udpNames = make(map[webKey]sessionName)
			}
			reason := " DNS association"
			if strings.Contains(l.Reason, "Pi-hole") {
				reason = " Pi-hole · DNS association"
			}
			a.udpNames[id] = sessionName{entry{l.Domain, t.Add(30 * time.Second)}, reason}
		}
		return
	}
	v := a.udpNames[id]
	if !t.Before(v.until) || l.Domain != "" && l.Domain != v.name {
		delete(a.udpNames, id)
		return
	}
	if l.Domain == "" {
		l.Domain = v.name
		l.Reason += v.reason + " · active UDP"
	}
	if v.until.Sub(t) < 15*time.Second {
		v.until = t.Add(30 * time.Second)
		a.udpNames[id] = v
	}
}

func (a *Applications) sweepNames(t time.Time) {
	if !t.Before(a.dnsSweep) {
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
