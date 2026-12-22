package source

import "testing"

func TestSustainedGap(t *testing.T) {
	var c coverageCheck
	s := OffloadStats{State: "active", Compared: 2}
	for i, want := range []bool{false, false, true, false} {
		s.Sequence++
		s.Upload += 2000000
		var n uint64
		if i == 3 {
			n = 2000000
		}
		for range 4 {
			if c.observe(s, n).Gap != want {
				t.Fatal(i)
			}
		}
	}
}
