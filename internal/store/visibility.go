package store

import (
	"strings"

	"wirehound/internal/model"
)

// NameCoverage partitions a whole device-day. Visibility can start partway
// through it. Never manufacture the missing intersections by subtracting a
// whole VPN total from unnamed traffic or a whole upload total from downloads.
func validVisibility(d *model.DailyDevice) bool {
	v := d.Visibility
	total := d.Up
	if v == nil || !plus(&total, d.Down) || v.Bytes == 0 || v.Named > v.Bytes ||
		v.Bytes > total || d.Resolved > total || v.Named > d.Resolved ||
		v.Bytes-v.Named > total-d.Resolved || v.Upload > d.Up || v.ContinuedDNS > v.Named {
		return false
	}
	subset := func(bytes, named uint64) bool {
		return named <= bytes && named <= v.Named && bytes-named <= v.Bytes-v.Named
	}
	if !subset(v.Upload, v.UploadNamed) || v.Bytes-v.Upload > d.Down ||
		!subset(v.WireGuard, v.WireGuardNamed) || !subset(v.Port443, v.Port443Named) {
		return false
	}
	if c := d.NameCoverage; c != nil {
		// readDay has already validated this disjoint partition.
		return v.ContinuedDNS <= c.DNS && v.WireGuard-v.WireGuardNamed <= c.OtherUDP+c.UDP443 &&
			v.Port443-v.Port443Named <= c.TCP443+c.UDP443 &&
			(v.Bytes != total || v.Port443-v.Port443Named == c.TCP443+c.UDP443)
	}
	return true
}

func wireGuardActivity(a activityDelta) bool { return a.proto == "UDP" && a.app == "WireGuard" }

// Called once per accepted delta, after hostname validation. Each subcounter
// is bounded by Bytes. Neither a port hint nor a learned app implies a site.
func recordVisibility(d *model.DailyDevice, a activityDelta) {
	if d.Visibility == nil {
		d.SiteTraffic = nil
		d.Visibility = &model.Visibility{}
	}
	v := d.Visibility
	if !plus(&v.Bytes, a.size) {
		d.Visibility = nil
		d.SiteTraffic = nil
		d.Limited = true
		return
	}
	var named uint64
	if a.domain != "" {
		named = a.size
		v.Named += named
		if strings.Contains(a.reason, "· active TCP") || strings.Contains(a.reason, "· active UDP") {
			switch nameMethod(a.reason) {
			case "DNS", "Pi-hole DNS":
				v.ContinuedDNS += named
			}
		}
	}
	recordSiteTraffic(d, a, named)
	if wireGuardActivity(a) {
		v.WireGuard += a.size
		v.WireGuardNamed += named
	}
	if a.port == 443 && (a.proto == "TCP" || a.proto == "UDP") {
		v.Port443 += a.size
		v.Port443Named += named
	}
	if a.upload {
		v.Upload += a.size
		v.UploadNamed += named
	}
}

func tunnelRole(role string) string {
	switch role {
	case "client", "server", "mixed":
		return role
	}
	return ""
}

func combineRoles(prior, next string) string {
	role := tunnelRole(next)
	if role == "" || role == prior {
		return prior
	}
	if prior == "" {
		return role
	}
	return "mixed"
}

// The older visibility sample can start earlier on the upgrade day.
// Keep recording it intact. Only split directions and ports where the
// intersections were measured together, including on nonstandard VPN ports.
func recordSiteTraffic(d *model.DailyDevice, a activityDelta, named uint64) {
	if d.SiteTraffic == nil {
		d.SiteTraffic = &model.SiteTraffic{}
	}
	s := d.SiteTraffic
	s.Bytes += a.size // bounded by the successful Visibility.Bytes increment
	if wireGuardActivity(a) {
		s.WireGuard += a.size
		if a.upload {
			s.WireGuardUpload += a.size
		}
		return
	}
	s.Named += named
	if a.upload {
		s.Upload += a.size
		s.UploadNamed += named
	}
	if a.port == 443 {
		switch a.proto {
		case "TCP":
			s.TCP443 += a.size
			s.TCP443Named += named
		case "UDP":
			s.UDP443 += a.size
			s.UDP443Named += named
		}
	}
}

func validSiteTraffic(d *model.DailyDevice) bool {
	s, v := d.SiteTraffic, d.Visibility
	if s == nil || v == nil || s.Bytes == 0 || s.Bytes > v.Bytes ||
		s.WireGuard > s.Bytes || s.WireGuard > v.WireGuard || s.WireGuardUpload > s.WireGuard {
		return false
	}
	outside := s.Bytes - s.WireGuard
	measured := v.Bytes - v.WireGuard
	named := v.Named - v.WireGuardNamed
	subset := func(n, known, total, visible uint64) bool {
		return known <= n && known <= visible && n-known <= total-visible
	}
	if !subset(outside, s.Named, measured, named) ||
		!subset(s.Upload, s.UploadNamed, outside, s.Named) ||
		!subset(s.Upload, s.UploadNamed, v.Upload, v.UploadNamed) ||
		!subset(outside-s.Upload, s.Named-s.UploadNamed, v.Bytes-v.Upload, v.Named-v.UploadNamed) ||
		!subset(s.TCP443, s.TCP443Named, outside, s.Named) ||
		!subset(s.UDP443, s.UDP443Named, outside-s.TCP443, s.Named-s.TCP443Named) ||
		!subset(s.TCP443+s.UDP443, s.TCP443Named+s.UDP443Named, v.Port443, v.Port443Named) {
		return false
	}
	up := s.Upload + s.WireGuardUpload
	return up <= v.Upload && s.Bytes-up <= v.Bytes-v.Upload
}

// Earlier provider lists could include a named peer. Even a complete
// Visibility sample cannot separate those matches retrospectively.
func legacyPeerMatches(d *model.DailyDevice) bool {
	if len(d.VPN) == 0 && (d.Visibility == nil || d.Visibility.WireGuard == 0) && d.WireGuardRole == "" {
		return false
	}
	if v := d.Visibility; v != nil && v.Bytes == d.Up+d.Down && v.WireGuard > 0 && v.WireGuardNamed == 0 {
		return false // A completely unnamed tunnel contributed no older matches.
	}
	return d.SiteTraffic == nil || d.SiteTraffic.Bytes != d.Up+d.Down || d.SiteTraffic.WireGuard == 0
}

// A missing comparable sample must not count as a day with zero providers.
func siteNamed(d *model.DailyDevice) uint64 {
	if legacyPeerMatches(d) {
		return 0
	}
	if s := d.SiteTraffic; s != nil && s.Bytes == d.Up+d.Down {
		return s.Named
	}
	return d.Resolved
}

// Never infer roles from stored fingerprint text. Imported evidence can
// annotate even a live interface record. Only accepted, typed observations
// populate this short-lived index. Daily summaries retain their own roles.
type tunnelSocket struct {
	dataset, scope, local, peer, mac string
	port                             uint16
}

type roleTimes struct{ client, server int64 }

func (b *dailyBook) observeTunnel(dataset string, a activityDelta) {
	role := tunnelRole(a.wireGuardRole)
	if role == "" || a.netFlow || a.port == 0 || a.mac == "" {
		return
	}
	if b.recentRoles == nil {
		b.recentRoles = map[tunnelSocket]roleTimes{}
	}
	key := tunnelSocket{dataset, a.scope, a.ip, a.peer, a.mac, a.port}
	v, seen := b.recentRoles[key]
	if !seen && len(b.recentRoles) >= 512 {
		for k, old := range b.recentRoles {
			if max(old.client, old.server) <= a.at-60 {
				delete(b.recentRoles, k)
			}
		}
		if len(b.recentRoles) >= 512 {
			return
		}
	}
	if role != "server" {
		v.client = max(v.client, a.at)
	}
	if role != "client" {
		v.server = max(v.server, a.at)
	}
	b.recentRoles[key] = v
}

func (b *dailyBook) annotateTunnels(q model.LocalQuery, out *model.LocalSnapshot) {
	if len(out.WireGuard) == 0 || !b.TryLock() {
		return
	}
	defer b.Unlock()
	// Tunnels span pages, while the identity check applies only to the
	// visible roster. Never transfer a role to an off-page or new occupant.
	for i := range out.WireGuard {
		t := &out.WireGuard[i]
		var mac string
		for _, h := range out.Hosts {
			if h.Scope == t.Scope && h.Address == t.Local {
				if !h.MixedHardware {
					mac = h.MAC
				}
				break
			}
		}
		if mac == "" {
			continue
		}
		v := b.recentRoles[tunnelSocket{q.Dataset, t.Scope, t.Local, t.Address, mac, t.Port}]
		fresh := func(at int64) bool {
			return at > 0 && at > q.DiagramAt.Unix()-60 && at <= t.LastSeen.Unix()
		}
		if fresh(v.client) {
			t.Role = "client"
		}
		if fresh(v.server) {
			t.Role = combineRoles(t.Role, "server")
		}
	}
}
