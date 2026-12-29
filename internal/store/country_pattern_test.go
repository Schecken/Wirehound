package store

import (
	"testing"
	"time"

	"wirehound/internal/model"
)

func TestCountryPatternScope(t *testing.T) {
	var port uint16 = 123
	route := countrySeries{group: model.CountryGroup{
		Scope: "lan", Client: countryIP, Peer: "198.51.100.5",
		Protocol: "UDP", Port: &port, Domain: "time.example.org",
		Records: []model.CountryMatch{{ID: "test", Hits: 3}},
	}}
	p := route.pattern("lab", "CN", nil, false)
	if p.Comparable || len(p.Address) != 64 || len(p.Site) != 64 || len(p.Route) != 64 || len(p.Proof) != 64 {
		t.Fatal("invalid local keys", p)
	}
	for _, other := range []*model.CountryPattern{route.pattern("guest", "CN", nil, false), route.pattern("lab", "HK", nil, false)} {
		if p.Address == other.Address || p.Site == other.Site || p.Route == other.Route || p.Proof == other.Proof {
			t.Fatal("comparison crossed dataset or country")
		}
	}
	for _, tc := range []struct {
		field                 string
		edit                  func(*model.CountryGroup)
		sameAddress, sameSite bool
	}{
		{"scope", func(g *model.CountryGroup) { g.Scope = "guest" }, false, false},
		{"client", func(g *model.CountryGroup) { g.Client = "192.0.2.8" }, false, false},
		{"peer", func(g *model.CountryGroup) { g.Peer = "198.51.100.6" }, false, true},
		{"site", func(g *model.CountryGroup) { g.Domain = "other.example.org" }, true, false},
		{"no site", func(g *model.CountryGroup) { g.Domain = "" }, true, false},
		{"protocol", func(g *model.CountryGroup) { g.Protocol = "TCP" }, true, true},
		{"port", func(g *model.CountryGroup) { g.Port = nil }, true, true},
	} {
		changed := route
		tc.edit(&changed.group)
		got := changed.pattern("lab", "CN", nil, false)
		if (p.Address == got.Address) != tc.sameAddress || (p.Site == got.Site) != tc.sameSite || p.Route == got.Route || p.Proof == got.Proof {
			t.Fatalf("wrong scope for %s", tc.field)
		}
	}
	route.group.Records[0].Hits++
	got := route.pattern("lab", "CN", nil, false)
	if p.Proof == got.Proof || p.Route != got.Route {
		t.Fatal("an uncorroborated sample accepted fresh matches")
	}
	route.reviewedWindow, route.earliest, route.group.PreviouslyReviewed = 1, 2, true
	route.reviewedSent, route.reviewedReceived = true, true
	if route.pattern("lab", "CN", nil, false).Previous != "both" || route.pattern("lab", "CN", nil, true).Previous != "" {
		t.Fatal("clipped history used for a direction comparison")
	}
	route.earliest = 1
	if route.pattern("lab", "CN", nil, false).Previous != "" {
		t.Fatal("split interval used for a direction comparison")
	}
}

func TestCountryPatternDevice(t *testing.T) {
	clients := map[[2]string]bool{{"lan", countryIP}: true}
	address := [2]string{"lan", countryIP}
	days := map[int64]countryDay{}
	var records []model.CountryMatch
	for age := range 2 {
		day := countryFixtureDay(age, "CN")
		days[day.Day] = projectCountryDay(day, "CN", clients)
		stamp := time.Unix(day.Day+60, 0).UTC().Format(time.RFC3339Nano)
		records = append(records, model.CountryMatch{First: stamp, Last: stamp, Hits: 1})
	}
	var port uint16 = 443
	s := countrySeries{group: model.CountryGroup{Scope: "lan", Client: countryIP, Peer: "198.51.100.5", Protocol: "TCP", Port: &port, Records: records}}
	pattern := func() *model.CountryPattern { return s.pattern("lab", "CN", days, false) }
	p := pattern()
	records[0].Hits++
	if !p.Comparable || p.Proof != pattern().Proof {
		t.Fatal("new hits lost a corroborated match")
	}
	earlier := days[countryToday-86400]
	device := earlier[address]
	reassigned := device
	reassigned.identity = key("lan", "other")
	earlier[address] = reassigned
	if pattern().Comparable {
		t.Fatal("accepted mixed occupants")
	}
	current := days[countryToday][address]
	current.identity = reassigned.identity
	days[countryToday][address] = current
	if got := pattern(); !got.Comparable || got.Proof == p.Proof {
		t.Fatal("address reassignment failed to change the device proof")
	}
	delete(earlier, address)
	if pattern().Comparable {
		t.Fatal("unavailable older identity reused the latest baseline")
	}
}
