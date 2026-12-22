package httpapi

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestRemoteLookupGuard(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "::1", "::ffff:10.0.0.1", "fe80::1", "fd00::1"} {
		if publicEndpoint(netip.MustParseAddr(a)) {
			t.Fatal(a)
		}
	}
	h := new(server)
	for _, q := range []string{"peer=localhost", "peer=127.0.0.1", "peer=198.51.100.1&peer=198.51.100.1", "peer=198.51.100.1&at=yesterday"} {
		r := httptest.NewRequest("GET", "/api/v1/endpoint?dataset=live&"+q, nil)
		w := httptest.NewRecorder()
		h.endpoint(t.Context(), w, r)
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
}
