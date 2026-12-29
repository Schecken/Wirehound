package store

import (
	"slices"
	"strings"
	"unicode"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
)

const maxAdDestinations = 16

// The origin of a hostname is independent of an application override.
func nameMethod(reason string) string {
	for _, method := range [...]string{"EVE hostname", "HTTP Host", "QUIC SNI", "TLS SNI"} {
		if strings.Contains(reason, method) {
			return method
		}
	}
	if strings.Contains(reason, "Pi-hole") && strings.Contains(reason, "DNS association") {
		return "Pi-hole DNS"
	}
	if strings.Contains(reason, "DNS answer") || strings.Contains(reason, "DNS association") {
		return "DNS"
	}
	return "Recorded"
}

// One transfer contributes to exactly one destination after its parent
// counter succeeds. Missing detail is the difference from that counter.
func recordAdDestination(d *model.DailyDevice, ad policy.AdService, a activityDelta) {
	source := nameMethod(a.reason)
	service := family(a.app, a.domain)
	if len(service) > 96 || strings.IndexFunc(service, unicode.IsControl) >= 0 || strings.Contains(a.reason, "App override") {
		service = ""
	}
	builtin, ok := policy.AdEndpoint(a.domain)
	custom := !ok || ad != builtin
	var fields passive.AdFields
	if !custom && a.upload && a.proto == "TCP" && source == "HTTP Host" {
		fields = a.fields
	}
	var dest, replace *model.AdDestination
	for i := range d.AdDestinations {
		v := &d.AdDestinations[i]
		if v.Domain == a.domain && v.Method == source && v.Provider == ad.Provider &&
			v.Category == ad.Category && v.Service == service && v.Custom == custom {
			dest = v
			break
		}
		if len(v.Fields) == 0 {
			replace = v
		}
	}
	if dest == nil {
		if len(d.AdDestinations) < maxAdDestinations {
			d.AdDestinations = append(d.AdDestinations, model.AdDestination{})
			dest = &d.AdDestinations[len(d.AdDestinations)-1]
		} else if fields != 0 && replace != nil {
			// Reserve room for actual field evidence before an ordinary
			// hostname. The evicted bytes remain in the provider total.
			dest = replace
		} else {
			return
		}
		*dest = model.AdDestination{Provider: ad.Provider, Category: ad.Category, Domain: a.domain,
			Method: source, Service: service, Custom: custom, First: a.at}
	}
	dest.First = min(dest.First, a.at)
	dest.Last = max(dest.Last, a.at)
	if a.upload {
		dest.Up += a.size
	} else {
		dest.Down += a.size
	}
	if fields != 0 {
		for _, field := range fields.Names() {
			if !slices.Contains(dest.Fields, field) {
				dest.Fields = append(dest.Fields, field)
			}
		}
	}
}

var fieldTypes = (^passive.AdFields(0)).Names()

// Older reports may carry only provider totals. Do not invent details, or
// expose arbitrary request values supplied in place of recognised field types.
func validAdDestinations(d *model.DailyDevice, day int64) bool {
	if len(d.AdDestinations) > maxAdDestinations {
		return false
	}
	type usage struct{ sent, received uint64 }
	used := make(map[string]usage)
	var totalUp, totalDown uint64
	for _, v := range d.AdDestinations {
		if !plus(&totalUp, v.Up) || !plus(&totalDown, v.Down) || totalUp > d.Up || totalDown > d.Down ||
			totalUp > d.Resolved || totalDown > d.Resolved-totalUp {
			return false
		}
		if v.Domain == "" || watchDomain(v.Domain) != v.Domain || len(v.Service) > 96 || len(v.Provider) > 64 ||
			v.Provider == "" || strings.IndexFunc(v.Service+v.Provider, unicode.IsControl) >= 0 ||
			(v.Category != "Ads" && v.Category != "Ad measurement" && v.Category != "Analytics") ||
			v.First < day || v.Last < v.First || v.Last >= day+86400 || v.Up == 0 && v.Down == 0 {
			return false
		}
		switch v.Method {
		case "DNS", "Pi-hole DNS", "HTTP Host", "TLS SNI", "QUIC SNI", "Recorded", "EVE hostname":
		default:
			return false
		}
		label := v.Provider + " · " + v.Category
		u := used[label]
		total := d.Ads[label]
		if !plus(&u.sent, v.Up) || !plus(&u.received, v.Down) || u.sent > total || u.received > total-u.sent {
			return false
		}
		if sent, ok := d.AdUploads[label]; ok && (sent > total || u.sent > sent || u.received > total-sent) {
			return false
		}
		used[label] = u
		if len(v.Fields) == 0 {
			continue
		}
		ad, ok := policy.AdEndpoint(v.Domain)
		if !ok || v.Custom || v.Method != "HTTP Host" || v.Up == 0 || ad.Provider != v.Provider || ad.Category != v.Category || len(v.Fields) > len(fieldTypes) {
			return false
		}
		for i, name := range v.Fields {
			if !slices.Contains(fieldTypes, name) || slices.Contains(v.Fields[:i], name) {
				return false
			}
		}
	}
	return true
}
