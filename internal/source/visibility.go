package source

// Observe changes in independent totals over matching sampling windows.
// Captured includes all LAN IP traffic, so this test deliberately errs on the
// side of silence. Never turn the difference into synthetic packet records.
type coverageCheck struct {
	previous OffloadStats
	captured uint64
	streak   int
}

func (c *coverageCheck) observe(s OffloadStats, total uint64) OffloadStats {
	if s.Sequence != c.previous.Sequence {
		prior := c.previous
		c.previous = s
		got := total - c.captured
		c.captured = total
		if prior.Sequence != 0 && s.Compared > 0 && s.Upload >= prior.Upload && s.Download >= prior.Download && (s.Upload-prior.Upload)+(s.Download-prior.Download) > got+got/4+(1<<20) {
			c.streak++
		} else {
			c.streak = 0
		}
	}
	s.Gap = c.streak >= 2
	return s
}
func (s OffloadStats) Partial() bool { return s.State == "active" || s.State == "limited" || s.Gap }
