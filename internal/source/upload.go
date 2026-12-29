package source

import (
	"net/netip"
	"time"
	"wirehound/internal/capture"
)

// One ring per sender. Count IP bytes once regardless of recipient count.
type uploadRing struct {
	bins   [60]uint64
	total  uint64
	last   int64
	active bool
}
type uploadWatch map[netip.Addr]*uploadRing

var excluded = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// PublicUploadPeer excludes local, multicast, and special-use addresses
// from upload notices. Callers must separately establish outbound direction.
func PublicUploadPeer(dst netip.Addr) bool {
	dst = dst.Unmap()
	if dst.IsPrivate() || !dst.IsGlobalUnicast() {
		return false
	}
	for _, n := range excluded {
		if n.Contains(dst) {
			return false
		}
	}
	return true
}

func (w *uploadWatch) observe(f capture.Frame, t time.Time, nets []netip.Prefix) bool {
	dst := f.Dst.Unmap()
	if !PublicUploadPeer(dst) {
		return false
	}
	local := false
	for _, n := range nets {
		if n.Contains(dst) {
			return false
		}
		local = local || n.Contains(f.Src)
	}
	if !local {
		return false
	}
	if *w == nil {
		*w = make(uploadWatch)
	}
	now := t.Unix()
	if now < 0 {
		return false
	}
	r := (*w)[f.Src]
	if r == nil {
		if len(*w) >= 1024 {
			for ip, v := range *w {
				if now-v.last >= 60 {
					delete(*w, ip)
				}
			}
			if len(*w) >= 1024 {
				return false
			}
		}
		r = &uploadRing{last: now}
		(*w)[f.Src] = r
	}
	if now < r.last || now-r.last >= 60 {
		*r = uploadRing{last: now}
	}
	for r.last < now {
		r.last++
		slot := r.last % 60
		r.total -= r.bins[slot]
		r.bins[slot] = 0
	}
	if r.total < 50000000 {
		r.active = false
	}
	r.bins[now%60] += uint64(f.IPBytes)
	r.total += uint64(f.IPBytes)
	if !r.active && r.total >= 50000000 {
		r.active = true
		return true
	}
	return false
}
