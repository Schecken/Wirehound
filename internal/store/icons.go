package store

import "strings"

// Only local device evidence may assign hardware artwork. If two roles
// conflict, leave it generic. Never infer a phone from a remote website.
func localIcon(role, hostname string) (string, string) {
	fallback := "Generic device · no clear local evidence"
	label, source := role, "Local label"
	if strings.HasPrefix(role, "Endpoint ") {
		source = "Inferred from device update endpoint"
	}
	if strings.HasPrefix(role, "LAN ") {
		source = "Inferred from local service port"
	}
	if strings.HasPrefix(role, "mDNS ") {
		source = "Observed service advertisement"
	}
	if label == "" || label == "Unknown" {
		label, source = hostname, "Self-reported DHCP name"
		if strings.HasSuffix(label, ".local") {
			source = "mDNS hostname"
		}
	}
	icon := ""
	for _, part := range strings.FieldsFunc(strings.ToLower(label), func(r rune) bool { return r < 'a' || r > 'z' }) {
		kind := ""
		switch part {
		case "phone", "iphone", "android", "pixel", "ipad", "tablet":
			kind = "phone"
		case "printer", "laserjet", "officejet", "print":
			kind = "printer"
		case "camera", "doorbell", "cam", "webcam":
			kind = "camera"
		case "nas", "storage", "server", "synology", "proxmox", "truenas", "qnap":
			kind = "server"
		case "tv", "television", "display", "chromecast", "appletv", "roku", "bravia", "firetv":
			kind = "tv"
		case "laptop", "macbook", "thinkpad", "notebook":
			kind = "laptop"
		case "roborock", "roomba", "vacuum":
			kind = "vacuum"
		case "desktop", "workstation", "pc":
			kind = "computer"
		case "router", "gateway", "accesspoint":
			kind = "router"
		case "sonos", "homepod", "speaker", "echo":
			kind = "speaker"
		case "watch":
			kind = "watch"
		case "console", "xbox", "playstation":
			kind = "console"
		}
		if kind == "" {
			continue
		}
		if icon != "" && icon != kind {
			return "device", "Generic device · conflicting local evidence"
		}
		icon = kind
	}
	if icon == "" {
		return "device", fallback
	}
	return icon, source + " · " + label
}
