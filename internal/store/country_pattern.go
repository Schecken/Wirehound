package store

import (
	"time"

	"wirehound/internal/model"
)

// Address and Site permit a narrow comparison with the same peer or named
// site. Neither can confer an expectation. Only the exact Route and Proof
// qualify. Bind every digest to this dataset, country and local endpoint.
func (s *countrySeries) pattern(dataset, code string, days map[int64]countryDay, limited bool) *model.CountryPattern {
	g := &s.group
	client := key("country-pattern/v1", dataset, code, g.Scope, g.Client)
	p := &model.CountryPattern{Address: key(client, "address", g.Peer)}
	if g.Domain != "" {
		p.Site = key(client, "site", g.Domain)
	}
	p.Route = key(p.Address, p.Site, g.Protocol, g.Port)
	if device, ok := corroborateCountryDevice(g, days); ok {
		p.Proof = key(p.Route, "device", device.key, device.identity)
		p.Comparable = true
	} else {
		// A new match, update, removal or reassignment must resurface.
		p.Proof = key(p.Route, "sample", g.Records)
	}
	// A split or clipped interval may omit a reply. Only compare with a
	// reviewed interval strictly before every displayed Inbox record.
	if !limited && g.PreviouslyReviewed && s.reviewedWindow < s.earliest {
		switch {
		case s.reviewedSent && s.reviewedReceived:
			p.Previous = "both"
		case s.reviewedSent:
			p.Previous = "sent"
		case s.reviewedReceived:
			p.Previous = "received"
		}
	}
	return p
}

// A country series can span several days and address occupants. The
// latest match's baseline alone cannot corroborate all those observations.
func corroborateCountryDevice(g *model.CountryGroup, days map[int64]countryDay) (countryDevice, bool) {
	var device countryDevice
	if len(days) == 0 || g.Port == nil || *g.Port == 0 || (g.Protocol != "TCP" && g.Protocol != "UDP") {
		return device, false
	}
	address := [2]string{g.Scope, g.Client}
	for _, record := range g.Records {
		first, errFirst := time.Parse(time.RFC3339Nano, record.First)
		last, errLast := time.Parse(time.RFC3339Nano, record.Last)
		if errFirst != nil || errLast != nil || first.Unix() < 0 || last.Before(first) || first.Unix()/300 != last.Unix()/300 {
			return countryDevice{}, false
		}
		d := days[last.Unix()/86400*86400][address]
		if !d.seen || first.Unix() < d.first || last.Unix() > d.last || !d.hours[last.Hour()] ||
			(device.key != "" && (device.key != d.key || device.identity != d.identity)) {
			return countryDevice{}, false
		}
		device = d
	}
	return device, device.key != ""
}
