package policy

import (
	_ "embed"
	"maps"
	"strings"
)

//go:embed ad-services.tsv
var serviceTable string

type AdService struct {
	Category, Provider string
}

var endpoints = func() map[string]AdService {
	result := make(map[string]AdService)
	for line := range strings.Lines(serviceTable) {
		name, rest, _ := strings.Cut(strings.TrimSpace(line), "\t")
		category, provider, _ := strings.Cut(rest, "\t")
		result[name] = AdService{category, provider}
	}
	return result
}()

// AdEndpoint classifies observed names only. A provider or IP alone cannot
// distinguish an ad endpoint from another service on the same network.
type AdList map[string]AdService

func BuiltinAds() AdList                       { return maps.Clone(endpoints) }
func AdEndpoint(name string) (AdService, bool) { return AdList(nil).Lookup(name) }
func (extra AdList) Lookup(name string) (AdService, bool) {
	if len(name) > 254 {
		return AdService{}, false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return AdService{}, false
	}
	for {
		if s, ok := extra[name]; ok {
			return s, true
		}
		if s, ok := endpoints[name]; ok {
			return s, true
		}
		_, suffix, ok := strings.Cut(name, ".")
		if !ok {
			return AdService{}, false
		}
		name = suffix
	}
}
