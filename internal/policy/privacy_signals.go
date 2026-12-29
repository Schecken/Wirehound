package policy

import "strings"

// PrivacySignal identifies a service from a hostname, never an app, user,
// payload, or completed action. Keep this separate from ad accounting:
// a camera upload, consent prompt, or diagnostic event isn't an ad.
func PrivacySignal(host string) (category, provider string) {
	if len(host) > 254 {
		return "", ""
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || !strings.Contains(host, ".") {
		return "", ""
	}
	// Reject malformed evidence before suffix matching. Don't turn a URL,
	// an email address, or a non-ASCII lookalike into a service label.
	for part := range strings.SplitSeq(host, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", ""
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", ""
			}
		}
	}
	host = strings.ToLower(host)

	// Exact endpoints, particularly for shared storage and multipurpose
	// vendors. Never inherit a bucket's classification from its parent.
	switch host {
	case "aoi-support-camera.s3.amazonaws.com", "aoi-support-parse.s3.amazonaws.com":
		return "Camera", "Lollipop"
	case "collect.moomoo.com", "collect.us.moomoo.com", "collect.sg.moomoo.com", "collect.futuau.com":
		return "Financial", "Moomoo / Futu"
	case "analytics.id5-tech.io":
		return "Identity", "ID5"
	case "idsync.rlcdn.com", "check.analytics.rlcdn.com":
		return "Identity", "LiveRamp"
	case "connectid.analytics.yahoo.com":
		return "Identity", "Yahoo ConnectID"
	case "api.intentiq.com":
		return "Identity", "Intent IQ"
	case "gum.criteo.com":
		return "Identity", "Criteo"
	case "static.hotjar.com", "script.hotjar.com", "in.hotjar.com", "vars.hotjar.com", "vc.hotjar.io":
		return "Session replay", "Hotjar"
	case "rs.fullstory.com", "edge.fullstory.com", "rs.eu1.fullstory.com", "edge.eu1.fullstory.com":
		return "Session replay", "FullStory"
	case "ohttp.ads.brave.com", "static.ads.brave.com":
		return "Advertising", "Brave"
	case "hbopenbid.pubmatic.com", "image6.pubmatic.com":
		return "Advertising", "PubMatic"
	case "tlx.3lift.com":
		return "Advertising", "TripleLift"
	case "prebid.the-ozone-project.com":
		return "Advertising", "Ozone Prebid"
	case "oa.openxcdn.net":
		return "Advertising", "OpenX"
	case "tr.outbrain.com":
		return "Advertising", "Outbrain"
	case "ib.adnxs.com":
		return "Advertising", "Microsoft Xandr"
	case "pixel.adsafeprotected.com", "dt.adsafeprotected.com":
		return "Verification", "Integral Ad Science"
	case "ep2.adtrafficquality.google":
		return "Verification", "Google"
	case "static.chartbeat.com", "ping.chartbeat.net", "mab.chartbeat.com":
		return "Audience", "Chartbeat"
	case "analytics-fe.digital-cloud-syd1.medallia.com.au":
		return "Analytics", "Medallia"
	case "tracking.typeform.com":
		return "Analytics", "Typeform"
	case "tracking.swap.fm":
		return "Analytics", "Swap.fm"
	case "logx.optimizely.com", "cdn.optimizely.com":
		return "Analytics", "Optimizely"
	case "edge.adobedc.net":
		return "Analytics", "Adobe Experience Platform"
	case "cdn.privacy-mgmt.com", "sourcepoint.theguardian.com":
		return "Consent", "Sourcepoint"
	case "http-intake.logs.datadoghq.com", "http-intake.logs.us3.datadoghq.com",
		"http-intake.logs.us5.datadoghq.com", "http-intake.logs.datadoghq.eu",
		"http-intake.logs.ap1.datadoghq.com", "http-intake.logs.ap2.datadoghq.com":
		return "Diagnostics", "Datadog Logs"
	case "firebaseinstallations.googleapis.com":
		return "Diagnostics", "Firebase Installations"
	case "firebaseremoteconfig.googleapis.com", "firebaseremoteconfigrealtime.googleapis.com":
		return "Diagnostics", "Firebase Remote Config"
	case "log.tailscale.com":
		return "Diagnostics", "Tailscale"
	case "logs.netflix.com", "nrdp.logs.netflix.com":
		return "Diagnostics", "Netflix"
	case "stats.lineageos.org":
		return "Diagnostics", "LineageOS"
	case "prod.tools.shortbread.analytics.console.aws.a2z.com":
		return "Analytics", "AWS Console"
	}

	// Service-specific namespaces with regional, tenant, or numbered hosts.
	for name := host; name != ""; _, name, _ = strings.Cut(name, ".") {
		switch name {
		case "id5-sync.com", "eu-1-id5-sync.com", "eu-3-id5-sync.com", "eu-4-id5-sync.com":
			return "Identity", "ID5"
		case "clarity.ms":
			return "Session replay", "Microsoft Clarity"
		case "ws.hotjar.com":
			return "Session replay", "Hotjar"
		case "permutive.app", "prmutv.co":
			return "Audience", "Permutive"
		case "imrworldwide.com":
			return "Audience", "Nielsen"
		case "scorecardresearch.com":
			return "Audience", "Comscore"
		case "dotmetrics.net":
			return "Audience", "DotMetrics"
		case "sc.omtrdc.net":
			return "Analytics", "Adobe Analytics"
		case "tps.dv.tech", "tps.doubleverify.com", "cdn.doubleverify.com":
			return "Verification", "DoubleVerify"
		case "cdn.onetrust.com", "cdn-au.onetrust.com", "cdn-apac.onetrust.com", "cdn-ukwest.onetrust.com",
			"geolocation.onetrust.com", "mobile-data.onetrust.io", "privacyportal.onetrust.com", "cdn.cookielaw.org":
			return "Consent", "OneTrust"
		case "events.data.microsoft.com":
			return "Diagnostics", "Microsoft"
		case "ingest.sentry.io", "ingest.us.sentry.io", "ingest.de.sentry.io":
			return "Diagnostics", "Sentry"
		case "browser-intake-datadoghq.com", "browser-intake-datadoghq.eu":
			return "Diagnostics", "Datadog Browser"
		case "telemetry.console.api.aws":
			return "Diagnostics", "AWS Console"
		}
	}
	if s, ok := AdEndpoint(host); ok {
		if s.Category == "Analytics" {
			return "Analytics", s.Provider
		}
		return "Advertising", s.Provider
	}
	return "", ""
}
