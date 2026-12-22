package intel

import (
	"net/netip"
	"testing"
)

func TestEmbeddedCountry(t *testing.T) {
	for ip, want := range map[string]string{"8.8.8.8": "US", "192.168.1.1": "", "127.0.0.1": "", "::1": "", "203.0.113.5": ""} {
		if got := countryFor(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s got %q want %q", ip, got, want)
		}
	}
}
