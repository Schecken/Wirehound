package source

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wirehound/internal/config"
)

type journal struct{ batches []Batch }

func (j *journal) Resume(context.Context, string, string, []netip.Prefix) (Position, error) {
	return Position{Line: 1}, nil
}
func (j *journal) Commit(_ context.Context, b Batch) (Stats, error) {
	j.batches = append(j.batches, b)
	return Stats{Accepted: len(b.Flows)}, nil
}

func TestBatchBounds(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/flow.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Split(string(raw), "\n")[0]
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	for _, tc := range []struct {
		name         string
		records      int
		tick         time.Duration
		length, want int
	}{
		{"elapsed", 512, 130 * time.Millisecond, 0, 2}, {"queue", 3, 0, 0, 3}, {"batch", 512, 0, 0, 128}, {"bytes", 512, 0, 64000, 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := line + strings.Repeat(" ", tc.length) + "\n"
			if err = os.WriteFile(path, []byte(strings.Repeat(content, tc.want+1)), 0600); err != nil {
				t.Fatal(err)
			}
			j := &journal{}
			var s config.Settings
			s.DataDir = dir
			s.Limits.Records = tc.records
			s.Limits.MiB = 1
			s.History.Metadata = 128
			var now time.Time
			imp := Importer{Settings: s, Sink: j, Now: func() time.Time { now = now.Add(tc.tick); return now }}
			a, err := imp.Run(t.Context(), path, "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
			if err != nil || len(j.batches) != 2 || a.Accepted != tc.want+1 {
				t.Fatal(a, len(j.batches), err)
			}
			first := j.batches[0]
			if len(first.Flows) != tc.want || first.Next != j.batches[1].Start || first.Next.Offset != int64(tc.want*len(content)) {
				t.Fatal(first.Next)
			}
		})
	}
}
