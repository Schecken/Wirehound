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

// GoogleTagHost was added after local lists shipped. Preserve existing
// overrides for that hostname or its previously unlisted parent domain.
const GoogleTagHost = "www.googletagmanager.com"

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
		if name == GoogleTagHost {
			if s, ok := extra["googletagmanager.com"]; ok {
				return s, true
			}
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

// Purpose describes the documented role of an exact service hostname.
// Never transfer that role to a subdomain, a custom match or a request.
// See docs/ad-privacy.md for the provider references.
func (s AdService) Purpose(host string) string {
	if service, ok := AdEndpoint(host); !ok || service != s {
		return ""
	}
	switch strings.TrimSuffix(strings.ToLower(host), ".") {
	case "o.isx.unity3d.com":
		return "In-app advertising"
	case "o-sdk.ads.unity3d.com":
		return "Unity Ads SDK"
	case "configv2.unityads.unity3d.com":
		return "Unity Ads SDK configuration"
	case "ms.applovin.com":
		return "Mobile advertising service"
	case "monetization-sdk.chartboost.com":
		return "In-app ad monetization SDK"
	case "impression.appsflyer.com", "view.adjust.com":
		return "Ad impression measurement"
	case "app.appsflyer.com", "app.adjust.com":
		return "Ad click attribution"
	case "s2s.adjust.com":
		return "Server-to-server event measurement"
	case "api2.amplitude.com", "api.eu.amplitude.com":
		return "Product analytics event collection"
	case "www.google-analytics.com", "region1.google-analytics.com":
		return "Google Analytics measurement"
	case "googleads.g.doubleclick.net":
		return "Google Ads · DoubleClick"
	case "pubads.g.doubleclick.net":
		return "DoubleClick · publisher ad requests"
	case "securepubads.g.doubleclick.net":
		return "DoubleClick · Google Publisher Tag"
	case "pagead2.googlesyndication.com":
		return "Probable AdSense or Google Publisher Tag"
	case "adsensecustomsearchads.com", "www.adsensecustomsearchads.com":
		return "AdSense Custom Search Ads"
	case GoogleTagHost:
		return "Google Tag Manager / Google tag · tag delivery"
	case "www.googleadservices.com":
		return "Google Ads · click and conversion services"
	case "admob.com", "www.admob.com", "apps.admob.com":
		return "Google AdMob"
	case "analytics.google.com":
		return "Google Analytics"
	case "app-measurement.com":
		return "Google app analytics"
	case "ads.youtube.com":
		return "YouTube Ads"
	case "analytics.tiktok.com":
		return "TikTok Ads · measurement SDK"
	}
	return ""
}
