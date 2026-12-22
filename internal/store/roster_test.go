package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestRoster(t *testing.T) {
	var r roster
	now := time.Now()
	for _, ip := range []string{"10.0.0.10", "10.0.0.2"} {
		r.remember("live", map[rosterID]model.LocalHost{{"lan", ip}: {Address: ip, Scope: "lan", LastSeen: now}})
	}
	for _, age := range []time.Duration{10 * time.Minute, 24 * time.Hour} {
		var out model.LocalSnapshot
		r.merge("live", now.Add(age), 0, &out, func(string) bool { return true })
		if age < 24*time.Hour && (len(out.Hosts) != 2 || out.Hosts[0].Address != "10.0.0.2") || age == 24*time.Hour && len(out.Hosts) != 0 {
			t.Fatal(out)
		}
	}
}
