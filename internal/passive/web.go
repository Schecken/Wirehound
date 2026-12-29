package passive

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type webKey struct {
	key
	local, remote int
}

// Read only length-delimited metadata from a single TLS ClientHello.
// A fragmented record can still contain a complete server_name extension.
func helloName(b []byte) string {
	if len(b) < 44 || b[0] != 22 || b[1] != 3 || b[5] != 1 || b[9] != 3 {
		return ""
	}
	n := func(x []byte) int { return int(binary.BigEndian.Uint16(x)) }
	end := min(len(b), 5+n(b[3:]), 9+(int(b[6])<<16)+n(b[7:]))
	if end < 44 {
		return ""
	}
	b = b[43:end]
	for _, width := range []int{1, 2, 1} {
		if len(b) < width {
			return ""
		}
		size := int(b[0])
		if width == 2 {
			size = n(b)
		}
		if len(b) < width+size {
			return ""
		}
		b = b[width+size:]
	}
	if len(b) < 2 {
		return ""
	}
	b = b[2:min(len(b), 2+n(b))]
	for len(b) >= 4 {
		kind, size := n(b), n(b[2:])
		b = b[4:]
		if size > len(b) {
			return ""
		}
		if kind == 0 {
			if size < 6 || n(b) != size-2 || b[2] != 0 || n(b[3:]) != size-5 {
				return ""
			}
			return clean(string(b[5:size]))
		}
		b = b[size:]
	}
	return ""
}

// WebPrefix is only a cheap reason to inspect a packet. A name must
// still come from the protocol parser, never from the port or prefix.
func WebPrefix(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] == 22 && b[1] == 3 {
		return true
	}
	switch string(b[:4]) {
	case "HTTP", "GET ", "POST", "HEAD", "PUT ", "PATC", "DELE", "OPTI":
		return true
	}
	return false
}

func webName(port int, b []byte) string {
	if port == 443 || port == 8443 {
		return helloName(b)
	}
	if !WebPrefix(b) {
		return ""
	}
	request, headers, ok := bytes.Cut(b, []byte("\r\n"))
	if !ok {
		return ""
	}
	method, rest, ok := bytes.Cut(request, []byte(" "))
	if !ok {
		return ""
	}
	switch string(method) {
	case "GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return ""
	}
	path, version, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(path) == 0 || (!bytes.Equal(version, []byte("HTTP/1.1")) && !bytes.Equal(version, []byte("HTTP/1.0"))) {
		return ""
	}
	var name string
	for len(headers) > 0 {
		line, rest, ok := bytes.Cut(headers, []byte("\r\n"))
		if !ok || len(line) == 0 {
			break
		}
		k, v, found := bytes.Cut(line, []byte(":"))
		if found && bytes.EqualFold(k, []byte("host")) {
			if name != "" {
				return ""
			}
			host, port, hasPort := strings.Cut(strings.TrimSpace(string(v)), ":")
			if hasPort {
				n, err := strconv.ParseUint(port, 10, 16)
				if err != nil || n == 0 {
					return ""
				}
			}
			name = clean(host)
			if name == "" {
				return ""
			}
		}
		headers = rest
	}
	return name
}

type webEntry struct {
	entry
	http bool
}

// AdRequestFields only accepts an HTTP request carrying its own matching Host.
// A name remembered for the socket is not enough. Do not follow fragments,
// decode TLS, or retain the request, target, header or field values.
func AdRequestFields(tcp []byte, host string) AdFields {
	if len(tcp) < 20 || tcp[13]&6 != 0 || host == "" {
		return 0
	}
	off := int(tcp[12]>>4) * 4
	if off < 20 || off >= len(tcp) || len(tcp)-off > 4096 {
		return 0
	}
	return visibleAdFields(tcp[off:], host)
}

func (o *Observer) web(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time, apps *Applications) {
	if down {
		src, dst = dst, src
	}
	if apps == nil && dst != 443 && dst != 8443 && dst != 8080 && dst != 80 {
		return
	}
	id := webKey{k, src, dst}
	// Check order before a delayed request or SYN can replace newer state.
	if o.connections[id].until.Sub(t) > 15*time.Minute || o.offers[id].until.Sub(t) > 10*time.Minute {
		return
	}
	if !down && len(b) >= 20 {
		if b[13]&2 != 0 {
			delete(o.connections, id)
			delete(o.offers, id)
			if apps != nil {
				delete(apps.pending, fragmentKey{id, ""})
			}
		}
		h := int(b[12]>>4) * 4
		if h >= 20 && h < len(b) {
			name := webName(dst, b[h:])
			isHTTP := name != "" && dst != 443 && dst != 8443
			if apps != nil && b[h] == 22 {
				if profile := offerProfile(b[h:]); profile != "" && len(o.offers) < 4096 {
					o.offers[id] = entry{profile, t.Add(10 * time.Minute)}
				}
				if name == "" {
					name = helloName(b[h:])
				}
			}
			if name == "" && apps != nil && (dst == 443 || dst == 8443) {
				name = apps.tlsPart(id, b[h:], binary.BigEndian.Uint32(b[4:]), t)
			}
			if _, err := netip.ParseAddr(name); strings.Contains(name, ".") && err != nil && len(o.connections) < 8192 {
				o.connections[id] = webEntry{entry{name, t.Add(15 * time.Minute)}, isHTTP}
			}
		}
	}
	if p := o.offers[id]; t.Before(p.until) {
		l.Reason += " TLS offer " + p.name
	}
	if e := o.connections[id]; t.Before(e.until) {
		l.Domain = e.name
		// Keep the name while a long-running connection remains active.
		e.until = t.Add(15 * time.Minute)
		o.connections[id] = e
		if len(b) >= 20 && b[13]&4 != 0 {
			delete(o.connections, id)
			delete(o.offers, id)
			if apps != nil {
				delete(apps.pending, fragmentKey{id, ""})
			}
		}
		if !e.http {
			l.Service = "HTTPS"
			l.Reason += " TLS SNI"
		} else {
			l.Service = "HTTP"
			l.Reason += " HTTP Host"
		}
	}
}

// Match whole DNS labels only. These names describe the service, not
// the contents transferred or the operating system of the client.
func serviceName(name string) string {
	for _, suffix := range []struct{ domain, label string }{
		{"anthropic.com", "Anthropic"}, {"claude.ai", "Claude"}, {"oaistatic.com", "ChatGPT"}, {"oaiusercontent.com", "ChatGPT"}, {"chatgpt.com", "ChatGPT"}, {"openai.com", "OpenAI"},
		{"dropboxusercontent.com", "Dropbox"}, {"onedrive.live.com", "OneDrive"}, {"officecdn.microsoft.com", "Microsoft 365"}, {"teams.microsoft.com", "Teams"}, {"zoom.us", "Zoom"}, {"slack-edge.com", "Slack"}, {"discordapp.net", "Discord"}, {"discord.gg", "Discord"},
		{"ttvnw.net", "Twitch"}, {"twitch.tv", "Twitch"}, {"nflxso.net", "Netflix"}, {"nflximg.net", "Netflix"}, {"disney-plus.net", "Disney+"}, {"dssott.com", "Disney+"}, {"primevideo.com", "Prime Video"}, {"aiv-cdn.net", "Prime Video"}, {"tiktokcdn.com", "TikTok"}, {"redditmedia.com", "Reddit"}, {"redd.it", "Reddit"}, {"epicgames.com", "Epic Games"}, {"githubusercontent.com", "GitHub"}, {"tailscale.com", "Tailscale"}, {"proxmox.com", "Proxmox"}, {"synology.com", "Synology"}, {"ui.com", "Ubiquiti"},
		{"roborock.com", "Roborock"}, {"roborock.cn", "Roborock"}, {"googlevideo.com", "YouTube"}, {"youtube.com", "YouTube"}, {"ytimg.com", "YouTube"},
		{"nflxvideo.net", "Netflix"}, {"netflix.com", "Netflix"}, {"spotify.com", "Spotify"},
		{"scdn.co", "Spotify"}, {"icloud.com", "iCloud"}, {"apple.com", "Apple"},
		{"windowsupdate.com", "Windows Update"}, {"microsoft.com", "Microsoft"},
		{"google.com", "Google"}, {"googleapis.com", "Google APIs"}, {"gstatic.com", "Google"},
		{"instagram.com", "Instagram"}, {"facebook.com", "Facebook"}, {"fbcdn.net", "Meta"},
		{"github.com", "GitHub"}, {"amazon.com", "Amazon"}, {"discord.com", "Discord"},
		{"playstation.net", "PlayStation"}, {"xboxlive.com", "Xbox Live"},
	} {
		if name == suffix.domain || strings.HasSuffix(name, "."+suffix.domain) {
			return suffix.label
		}
	}
	return ""
}

// Fingerprint only the ordered cipher and extension identifiers. Exclude
// session IDs, names, random bytes, extension bodies and GREASE values.
func offerProfile(b []byte) string {
	if len(b) < 44 || b[0] != 22 || b[1] != 3 || b[5] != 1 {
		return ""
	}
	end := 5 + int(binary.BigEndian.Uint16(b[3:]))
	if end > len(b) || end < 44 {
		return ""
	}
	x := 44 + int(b[43])
	if x+2 > end {
		return ""
	}
	size := int(binary.BigEndian.Uint16(b[x:]))
	x += 2
	if size == 0 || size%2 != 0 || x+size >= end {
		return ""
	}
	hash := sha256.New()
	add := func(v []byte) {
		if v[0] != v[1] || v[0]&15 != 10 {
			hash.Write(v[:2])
		}
	}
	for i := 0; i < size; i += 2 {
		add(b[x+i:])
	}
	hash.Write([]byte{255})
	x += size
	x += 1 + int(b[x])
	if x+2 > end {
		return ""
	}
	stop := x + 2 + int(binary.BigEndian.Uint16(b[x:]))
	if stop > end {
		return ""
	}
	for x += 2; x < stop; {
		if x+4 > stop {
			return ""
		}
		add(b[x:])
		x += 4 + int(binary.BigEndian.Uint16(b[x+2:]))
		if x > stop {
			return ""
		}
	}
	return hex.EncodeToString(hash.Sum(nil)[:6])
}
