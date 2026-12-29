package store

import (
	"strings"
	"testing"
	"wirehound/internal/model"
)

func TestHardwareHint(t *testing.T) {
	h := model.LocalHost{MAC: "00:11:32:00:00:01", Icon: "device"}
	hardwareHint(&h)
	if h.Icon != "server" || !strings.Contains(h.Manufacturer, "Synology") || !strings.Contains(h.Evidence, h.Manufacturer) || h.Name != "" {
		t.Fatal(h)
	}
	h.Icon = "camera"
	hardwareHint(&h)
	if h.Icon != "camera" {
		t.Fatal("stronger evidence replaced")
	}
	for _, ip := range []string{"02:11:32:00:00:01", "01:11:32:00:00:01", "invalid"} {
		if manufacturer(ip) != "" {
			t.Fatal(ip)
		}
	}
}

func TestApplianceRoles(t *testing.T) {
	h := model.LocalHost{MAC: "b0:4a:39:00:00:01", Icon: "device"}
	hardwareHint(&h)
	if h.Icon != "vacuum" {
		t.Fatal(h)
	}
	for host, want := range map[string]string{"studio-laptop": "laptop", "roborock-v2": "vacuum", "unknown": "device"} {
		if k, _ := localIcon("", host); k != want {
			t.Fatal(host, k)
		}
	}
}
