package policy

import (
	"strings"
	"testing"
)

func TestAdPrivacyPack(t *testing.T) {
	cfg, err := Load("../../contracts/ad-privacy.json")
	if err != nil || len(cfg.Rules) != 8 || len(cfg.Routes) != 0 {
		t.Fatalf("invalid local pack: %v", err)
	}
	var engine Engine
	for _, r := range cfg.Rules {
		if r.Kind != "tracker" || !r.Enabled || len(r.Routes) != 0 || r.WindowMinutes != 60 {
			t.Fatal(r)
		}
		for _, name := range []string{r.Value, strings.ToUpper(r.Value), "edge." + r.Value} {
			for _, other := range cfg.Rules {
				if engine.Evaluate(other, Event{Domain: name}).Match != (other.ID == r.ID) {
					t.Fatal(name, other.ID)
				}
			}
		}
		for _, name := range []string{"", "Unknown", "bad" + r.Value, r.Value + ".example.org", "unity3d.com", "configv2.unityads.unity3d.com", "gs-loc.apple.com"} {
			result := engine.Evaluate(r, Event{Domain: name, Service: "Unity Ads", Peer: "203.0.113.1"})
			if result.Match || (name == "" || name == "Unknown") && !result.Insufficient {
				t.Fatal(r.ID, name, result)
			}
		}
	}
}

func TestAdEndpoint(t *testing.T) {
	if len(endpoints) != strings.Count(serviceTable, "\n") {
		t.Fatal("duplicate rows")
	}
	for domain, entry := range endpoints {
		if !strings.Contains(domain, ".") || strings.ContainsAny(domain, " /*:") || entry.Provider == "" || entry.Category != "Ads" && entry.Category != "Analytics" && entry.Category != "Ad measurement" {
			t.Fatal(domain, entry)
		}
	}
	cfg, err := Load("../../contracts/ad-privacy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range cfg.Rules {
		if _, ok := AdEndpoint(rule.Value); !ok {
			t.Fatal(rule.Value)
		}
	}
	if s, ok := AdEndpoint("Edge.O.ISX.UNITY3D.COM."); !ok || s.Provider != "Unity" || s.Category != "Ads" {
		t.Fatal(s)
	}
	for _, name := range []string{"example.net", "ads.yahoo.com.example.net", "notdoubleclick.net", "unity3d.com", "gs-loc.apple.com", "finance.yahoo.com", "appsflyer.com", "a..doubleclick.net", "192.0.2.1"} {
		if _, ok := AdEndpoint(name); ok {
			t.Fatal(name)
		}
	}
}
