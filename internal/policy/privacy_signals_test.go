package policy

import (
	"strings"
	"testing"
)

func TestPrivacySignal(t *testing.T) {
	for _, c := range []struct{ host, category, provider string }{
		{"d1.eu-3-id5-sync.com", "Identity", "ID5"},
		{"lb.eu-1-id5-sync.com", "Identity", "ID5"},
		{"d7.eu-4-id5-sync.com", "Identity", "ID5"},
		{"d1.eu-3.id5-sync.com", "Identity", "ID5"},
		{"idsync.rlcdn.com", "Identity", "LiveRamp"},
		{"connectid.analytics.yahoo.com", "Identity", "Yahoo ConnectID"},
		{"api.intentiq.com", "Identity", "Intent IQ"},
		{"r.clarity.ms", "Session replay", "Microsoft Clarity"},
		{"edge.eu1.fullstory.com", "Session replay", "FullStory"},
		{"static.hotjar.com", "Session replay", "Hotjar"},
		{"tlx.3lift.com", "Advertising", "TripleLift"},
		{"hbopenbid.pubmatic.com", "Advertising", "PubMatic"},
		{"prebid.the-ozone-project.com", "Advertising", "Ozone Prebid"},
		{"ohttp.ads.brave.com", "Advertising", "Brave"},
		{"ads.mozilla.org", "Advertising", "Mozilla"},
		{"securepubads.g.doubleclick.net", "Advertising", "Google"},
		{"o123.ingest.us.sentry.io", "Diagnostics", "Sentry"},
		{"self.events.data.microsoft.com", "Diagnostics", "Microsoft"},
		{"http-intake.logs.us5.datadoghq.com", "Diagnostics", "Datadog Logs"},
		{"browser-intake-datadoghq.com", "Diagnostics", "Datadog Browser"},
		{"collect.us.moomoo.com", "Financial", "Moomoo / Futu"},
		{"collect.futuau.com", "Financial", "Moomoo / Futu"},
		{"mobile-data.onetrust.io", "Consent", "OneTrust"},
		{"cdn.privacy-mgmt.com", "Consent", "Sourcepoint"},
		{"aoi-support-camera.s3.amazonaws.com", "Camera", "Lollipop"},
		{"aoi-support-parse.s3.amazonaws.com", "Camera", "Lollipop"},
		{"ping.chartbeat.net", "Audience", "Chartbeat"},
		{"sb.scorecardresearch.com", "Audience", "Comscore"},
		{"secure-dcr.imrworldwide.com", "Audience", "Nielsen"},
		{"api.permutive.app", "Audience", "Permutive"},
		{"pixel.adsafeprotected.com", "Verification", "Integral Ad Science"},
		{"tps.doubleverify.com", "Verification", "DoubleVerify"},
		{"www.google-analytics.com", "Analytics", "Google"},
		{"tracking.typeform.com", "Analytics", "Typeform"},
	} {
		for _, h := range []string{c.host, strings.ToUpper(c.host) + "."} {
			if cat, p := PrivacySignal(h); cat != c.category || p != c.provider {
				t.Errorf("%s: got %q %q, want %q %q", h, cat, p, c.category, c.provider)
			}
		}
		if cat, p := PrivacySignal(c.host + ".example.org"); cat != "" || p != "" {
			t.Errorf("suffix spoof: %s", c.host)
		}
	}
}

func TestPrivacySignalAvoidsAmbiguousHosts(t *testing.T) {
	for _, h := range []string{"", "Unknown", "192.0.2.1", "graph.facebook.com", "connect.facebook.net", "s3.amazonaws.com",
		"other.s3.amazonaws.com", "other.aoi-support-camera.s3.amazonaws.com", "parse-api.lollipop.camera", "moomoo.com", "login.moomoo.com",
		"datadoghq.com", "sentry.io", "api.sentry.io", "microsoft.com", "googleapis.com", "firebaseappcheck.googleapis.com", "notid5-sync.com", "bad-eu-3-id5-sync.com", "eu-3-id5-sync.com.invalid",
		"bad..clarity.ms", "-invalid.id5-sync.com", "https://a.clarity.ms", "a.id5-sync.com:443", "b@x.doubleclick.net", strings.Repeat("a", 64) + ".id5-sync.com"} {
		if cat, p := PrivacySignal(h); cat != "" || p != "" {
			t.Errorf("%q: unexpected %q %q", h, cat, p)
		}
	}
}
