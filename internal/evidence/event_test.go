package evidence

import (
	"fmt"
	"testing"
	"time"
)

const syntheticAlert = `{"timestamp":"%s","flow_id":41000000000000,"event_type":"alert","src_ip":"192.0.2.1","src_port":49800,"dest_ip":"192.0.2.8","dest_port":49006,"proto":"UDP","alert":{"action":"allowed","gid":1,"signature_id":2200075,"rev":2,"signature":"Synthetic checksum alert","category":"Example","severity":3}}`

func TestAlertTimestamps(t *testing.T) {
	want := time.Date(2026, 1, 1, 3, 4, 5, 123456000, time.UTC)
	for _, stamp := range []string{
		"2026-01-01T03:04:05.123456+0000",
		"2026-01-01T03:04:05.123456Z",
		"2026-01-01T14:04:05.123456+11:00",
		"2025-12-31T22:04:05.123456-0500",
	} {
		raw := []byte(fmt.Sprintf("eve: "+syntheticAlert, stamp))
		a, got, err := ParseAlert(raw)
		if err != nil || got != want || a.Alert.ID != 2200075 || a.Timestamp != stamp {
			t.Errorf("timestamp %s: got %v, %v", stamp, got, err)
		}
	}
	for _, stamp := range []string{"", "+0000", "2026-01-01T03:04:05", "2026-01-01T03:04:05Z+0000"} {
		if _, _, err := ParseAlert([]byte(fmt.Sprintf(syntheticAlert, stamp))); err == nil {
			t.Errorf("accepted %q", stamp)
		}
	}
}

func BenchmarkParseSuricataAlert(b *testing.B) {
	raw := []byte(fmt.Sprintf(syntheticAlert, "2026-01-01T03:04:05.123456+0000"))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := ParseAlert(raw); err != nil {
			b.Fatal(err)
		}
	}
}
