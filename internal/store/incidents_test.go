package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestIncidentLinks(t *testing.T) {
	first := incidentSignal{0, "lan", "open", "a", "b", "First", int64(time.Hour), 1}
	signals := []incidentSignal{first}
	for i := 1; i <= 6; i++ {
		s := first
		s.index = i
		s.at -= int64(i*2) * int64(time.Minute)
		s.rule = int64(i + 1)
		switch i {
		case 1:
			s.src, s.dst = s.dst, s.src
			s.title = "Reverse"
		case 2:
			s.rule = 2
		case 3:
			s.scope = "guest"
		case 4:
			s.state = "archived"
		case 5:
			s.dst = "c"
		}
		signals = append(signals, s)
	}
	reviews := make([]model.AlertReview, len(signals))
	linkIncidents(reviews, signals)
	if n := reviews[0].RelatedRules; len(n) != 1 || n[0] != "Reverse" {
		t.Fatal(n)
	}
}
