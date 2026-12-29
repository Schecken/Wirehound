package store

import (
	_ "embed"
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"wirehound/internal/model"
)

// Public IEEE MA-L assignments. Each record stores a 24-bit prefix followed
// by a 24-bit offset into the deduplicated NUL-terminated name table.
//
//go:embed oui.dat
var oui string

func manufacturer(address string) string {
	mac, err := net.ParseMAC(address)
	if err != nil || len(mac) != 6 || mac[0]&3 != 0 {
		return ""
	}
	end := 4 + int(binary.BigEndian.Uint32([]byte(oui[:4])))
	table := oui[4:end]
	prefix := string(mac[:3])
	i := 6 * sort.Search(len(table)/6, func(i int) bool { return table[6*i:6*i+3] >= prefix })
	if i == len(table) || table[i:i+3] != prefix {
		return ""
	}
	off := int(table[i+3])<<16 | int(table[i+4])<<8 | int(table[i+5])
	name, _, _ := strings.Cut(oui[end+off:], "\x00")
	return name
}

// Both diagram readers can combine observations before and after an IP
// reassignment. A name or device type from one record cannot label both.
func identifyHost(h *model.LocalHost, mac, role, hint string, mixed bool) {
	if mixed {
		h.MixedHardware = true
		h.Name, h.Icon, h.Evidence = "", "device", "Multiple hardware addresses seen at this IP"
		return
	}
	h.MAC = mac
	h.Icon, h.Evidence = localIcon(role, hint)
	hardwareHint(h)
}

func hardwareHint(h *model.LocalHost) {
	vendor := manufacturer(h.MAC)
	if vendor == "" {
		return
	}
	h.Manufacturer = vendor
	if h.Icon == "device" && !strings.Contains(h.Evidence, "conflicting") {
		v := strings.ToLower(vendor)
		for _, rule := range []struct{ prefix, kind string }{
			{"sonos", "speaker"}, {"bose corporation", "speaker"}, {"roku", "tv"},
			{"synology", "server"}, {"qnap", "server"}, {"proxmox", "server"},
			{"mikrotik", "router"}, {"routerboard", "router"},
			{"hikvision", "camera"}, {"hangzhou hikvision", "camera"}, {"reolink", "camera"},
			{"axis communications", "camera"}, {"nintendo", "console"}, {"sony interactive entertainment", "console"},
			{"raspberry pi", "computer"}, {"irobot", "vacuum"}, {"roborock", "vacuum"}, {"beijing roborock", "vacuum"},
		} {
			if strings.HasPrefix(v, rule.prefix) {
				h.Icon = rule.kind
				h.Evidence = "Possible " + rule.kind + " · manufacturer hint"
				break
			}
		}
	}
	h.Evidence += " · MAC vendor · " + vendor
}
