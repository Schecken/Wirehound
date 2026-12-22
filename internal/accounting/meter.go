// Package accounting reconciles settled observations. It never reads wall time.
package accounting

import (
	"net/netip"
	"wirehound/internal/model"
)

type Series struct {
	End            int64
	Bytes, Packets uint64
	Closed         bool
}
type Decision struct {
	Disposition    string
	Bytes, Packets uint64
	Next           *Series
}

func Measure(f model.Flow, prev *Series) Decision {
	switch f.Counter {
	case "provisional":
		return Decision{Disposition: "provisional"}
	case "delta":
		return Decision{Disposition: "accepted", Bytes: f.Bytes, Packets: f.Packets}
	}
	next := &Series{f.End.UnixNano(), f.Bytes, f.Packets, f.Final}
	if prev == nil {
		if !f.Zero {
			return Decision{Disposition: "baseline", Next: next}
		}
		prev = &Series{}
	} else if prev.Closed || next.End < prev.End || f.Bytes < prev.Bytes || f.Packets < prev.Packets ||
		(next.End == prev.End && (prev.Bytes != f.Bytes || prev.Packets != f.Packets)) {
		return Decision{Disposition: "quarantined"}
	}
	return Decision{"accepted", f.Bytes - prev.Bytes, f.Packets - prev.Packets, next}
}

func Direction(f model.Flow, nets []netip.Prefix) (direction, local, peer string) {
	var src, dst bool
	for _, p := range nets {
		src = src || p.Contains(f.Src)
		dst = dst || p.Contains(f.Dst)
	}
	switch {
	case src && dst:
		direction = "internal"
	case src:
		direction = "upload"
	case dst:
		return "download", f.Dst.String(), f.Src.String()
	default:
		direction = "unknown"
	}
	return direction, f.Src.String(), f.Dst.String()
}
