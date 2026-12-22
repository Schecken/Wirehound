package source

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
	"wirehound/internal/heavy"
)

func TestLocalEVE(t *testing.T) {
	if _, e := ListenEVE(80); e == nil {
		t.Fatal("privileged port")
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	probe, e := net.ListenUDP("udp4", addr)
	if e != nil {
		t.Fatal(e)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	l, e := ListenEVE(port)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, e := net.DialUDP("udp4", nil, l.conn.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	raw := "<134> sensor suricata: " + fmt.Sprintf(`{"timestamp":"%s","event_type":"alert","src_ip":"192.0.2.1","dest_ip":"198.51.100.1","alert":{"signature_id":42,"signature":"Example"}}`, time.Now().UTC().Format(time.RFC3339))
	for _, s := range []string{"bad", strings.Replace(raw, "alert", "dns", 1), raw} {
		if _, e = c.Write([]byte(s)); e != nil {
			t.Fatal(e)
		}
	}
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	e = l.Run(ctx, func(_ context.Context, b []heavy.Event) error {
		if len(b) != 1 || b[0].Alert.Alert.ID != 42 {
			t.Fatal("wrong batch")
		}
		cancel()
		return nil
	})
	if e != nil || !strings.Contains(l.Status(), "1 saved · 2 ignored") {
		t.Fatal(e, l.Status())
	}
}
