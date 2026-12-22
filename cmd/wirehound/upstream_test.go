package main

import (
	"strings"
	"testing"
)

func TestReplayReconcilesEVE(t *testing.T) {
	const alert = `{"event_type":"alert","alert":{"signature_id":123}}` + "\n"
	const stats = `{"event_type":"stats","stats":{"decoder":{"pkts":2},"detect":{"engines":[{"rules_loaded":439,"rules_skipped":0,"rules_failed":0}],"alert":1,"alert_queue_overflow":0}}}`
	raw := alert + stats
	result, err := readReplay(strings.NewReader(raw), 2)
	if err != nil || result.Rules != 439 || result.BySID[123] != 1 {
		t.Fatal(result, err)
	}
	for _, bad := range []string{stats, alert, alert + raw, raw + "{", strings.Repeat(" ", 1<<20) + raw,
		strings.Replace(raw, "pkts\":2", "pkts\":1", 1),
		strings.Replace(raw, "skipped\":0", "skipped\":1", 1),
		strings.Replace(raw, "failed\":0", "failed\":1", 1),
		strings.Replace(raw, "overflow\":0", "overflow\":1", 1),
		strings.Replace(raw, "rules_failed", "missing", 1)} {
		if _, err := readReplay(strings.NewReader(bad), 2); err == nil {
			t.Fatal("accepted incomplete replay")
		}
	}
}
