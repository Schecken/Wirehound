package passive

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"wirehound/internal/appdb"
)

// AdFields is the only output of request inspection. No field values or
// input-selected labels are retained. Keep the public bits in this order.
type AdFields uint32

const (
	adCoordinates AdFields = 1 << iota
	adIdentifier
	adBundle
	adModel
	adOS
	adScreen
	adLanguage
	adVendorID
	adIP
	adOperator
	adNetwork
	adZone
	adBattery
	adBrightness
	adHeadset
	adVolume
	adCores
	adBoot
	adFreeMemory
	adMemory
	adFreeSpace
	adCountry
	adEventTime
	adDomain
	adClient
	adMeasurement
	adEvent
	adPublisher
	// Parser-only components. A pair must belong to a single object.
	adLat
	adLon
	adWidth
	adHeight
)

func (f AdFields) Names() []string {
	var out []string
	for i, name := range [...]string{
		"Coordinates", "Advertising ID", "App bundle", "Device model", "OS version", "Screen size", "Language",
		"Vendor ID", "IP address", "Network operator", "Connection type", "Time zone", "Battery status",
		"Screen brightness", "Wired headset", "Audio volume", "CPU count", "Boot time", "Free memory",
		"Total memory", "Free storage", "Country code", "Event timestamp", "Domain field",
		"Analytics client ID", "Measurement ID", "Event name", "Publisher ID",
	} {
		if f&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// Initialise the bounded patterns only when the optional detector is used.
// Check the coordinate limits as decimals to avoid rounding past a pole.
var adFormats = sync.OnceValue(func() map[AdFields]*regexp.Regexp {
	uuid := regexp.MustCompile("^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
	fraction := regexp.MustCompile("^(?:0(?:[.][0-9]{1,18})?|1(?:[.]0{1,18})?)$")
	quantity := regexp.MustCompile("^(?:0|[1-9][0-9]{0,17})$")
	return map[AdFields]*regexp.Regexp{
		adLat:         regexp.MustCompile("^-?(?:[0-8]?[0-9](?:[.][0-9]{1,15})?|90(?:[.]0{1,15})?)$"),
		adLon:         regexp.MustCompile("^-?(?:(?:1[0-7][0-9]|[0-9]{1,2})(?:[.][0-9]{1,15})?|180(?:[.]0{1,15})?)$"),
		adClient:      regexp.MustCompile(`^[1-9][0-9]{0,19}[.][1-9][0-9]{0,19}$`),
		adMeasurement: regexp.MustCompile(`^G-[A-Z0-9]{6,14}$`),
		adEvent:       regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,39}$`),
		adPublisher:   regexp.MustCompile(`^ca-pub-[0-9]{16}$`),
		adIdentifier:  uuid,
		adBundle:      regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]*(?:[.][A-Za-z][A-Za-z0-9_-]*)+$"),
		adModel:       regexp.MustCompile("^[A-Za-z][A-Za-z._ -]*[0-9][A-Za-z0-9,._ -]*$"),
		adOS:          regexp.MustCompile("^[1-9][0-9]{0,2}(?:[.][0-9]{1,4}){0,3}$"),
		adWidth:       regexp.MustCompile("^[1-9][0-9]{1,3}$"),
		adHeight:      regexp.MustCompile("^[1-9][0-9]{1,3}$"),
		adLanguage:    regexp.MustCompile("^[A-Za-z]{2}(?:[-_][A-Za-z]{2})?$"),
		adVendorID:    uuid,
		adOperator:    regexp.MustCompile("^(?:[0-9]{5,10}|[A-Za-z][A-Za-z0-9 .&_-]{1,47})$"),
		adNetwork:     regexp.MustCompile("(?i)^(?:wi-?fi|wlan|mobile|cellular|ethernet|[2-5]g|lte)$"),
		adZone:        regexp.MustCompile("^(?:[A-Z]{2,5}|[A-Za-z_]+(?:/[A-Za-z_+-]+){1,2}|(?:GMT|UTC)?[+-](?:0[0-9]|1[0-4]):?(?:00|15|30|45))$"),
		adBattery:     regexp.MustCompile("(?i)^(?:[0-4]|charging|discharging|full|unplugged)$"),
		adBrightness:  fraction,
		adHeadset:     regexp.MustCompile("^(?:true|false)$"),
		adVolume:      fraction,
		adCores:       regexp.MustCompile("^[1-9][0-9]{0,2}$"),
		adBoot:        regexp.MustCompile("^[1-9][0-9]{8,12}$"),
		adFreeMemory:  quantity,
		adMemory:      quantity,
		adFreeSpace:   quantity,
		adCountry:     regexp.MustCompile("^[A-Za-z]{2}$"),
		adEventTime:   regexp.MustCompile("^[1-9][0-9]{8,12}$"),
	}
})

type adRequest struct {
	path        string
	host        string
	count       int
	used, found AdFields
}

type adObject struct {
	parts   AdFields
	compact AdFields
	nonzero bool
}

// The compact keys in the published Unity example are ambiguous on their
// own. Require an exact host, top-level object and corroborating structure.
// Never interpret the value of a consent or location flag.
func (r *adRequest) finish(obj adObject) {
	if obj.compact&(adIP|adVendorID) != 0 && (obj.compact&(obj.compact-1) != 0 ||
		obj.parts&(adLat|adLon) == adLat|adLon && obj.nonzero) {
		r.found |= obj.compact
	}
}

func (r *adRequest) field(obj *adObject, parent, key, value string) bool {
	var bit AdFields
	compact := false
	switch key {
	case "lat", "latitude":
		bit = adLat
	case "lon", "lng", "longitude":
		bit = adLon
	case "idfa", "gaid", "aaid", "advertisingtrackingid", "advertisingid", "advertising_id":
		bit = adIdentifier
	case "appbundle", "app_bundle", "appbundleid", "bundleid":
		bit = adBundle
	case "devicemodel", "device_model":
		bit = adModel
	case "osversion", "os_version":
		bit = adOS
	case "screenwidth", "screen_width":
		bit = adWidth
	case "screenheight", "screen_height":
		bit = adHeight
	case "devicelanguage", "device_language", "applanguage":
		bit = adLanguage
	case "idfv", "vendoridentifier", "identifierforvendor":
		bit = adVendorID
	case "clientip", "client_ip", "deviceip", "device_ip":
		bit = adIP
	case "networkoperator", "network_operator":
		bit = adOperator
	case "connectiontype", "connection_type":
		bit = adNetwork
	case "timezone", "time_zone":
		bit = adZone
	case "batterystatus", "battery_status":
		bit = adBattery
	case "screenbrightness", "screen_brightness":
		bit = adBrightness
	case "wiredheadset", "wired_headset":
		bit = adHeadset
	case "audiovolume", "audio_volume":
		bit = adVolume
	case "cpucount", "cpu_count":
		bit = adCores
	case "systemboottime", "system_boot_time":
		bit = adBoot
	case "freememory", "free_memory":
		bit = adFreeMemory
	case "totalmemory", "total_memory":
		bit = adMemory
	case "devicefreespace", "device_free_space":
		bit = adFreeSpace
	case "countrycode", "country_code":
		bit = adCountry
	case "eventtimestamp", "event_timestamp":
		bit = adEventTime
	default:
		switch {
		// Compact Google parameters have other meanings outside these endpoints.
		case parent == "" && (r.host == "www.google-analytics.com" || r.host == "region1.google-analytics.com") && r.path == "/g/collect":
			switch key {
			case "cid":
				bit = adClient
			case "tid":
				bit = adMeasurement
			case "en":
				bit = adEvent
			default:
				return true
			}
		case parent == "" && r.host == "pagead2.googlesyndication.com" && r.path == "/pagead/js/adsbygoogle.js" && key == "client":
			bit = adPublisher
		case parent == "app" && key == "bundle":
			bit = adBundle
		case parent == "device" && key == "model":
			bit = adModel
		case parent == "device" && key == "language":
			bit = adLanguage
		case parent == "device" && (key == "ip" || key == "ipv6"):
			bit = adIP
		case parent == "" && r.host == "configv2.unityads.unity3d.com" && key == "volume":
			bit = adVolume
		case parent == "" && r.host == "o.isx.unity3d.com":
			compact = true
			switch key {
			case "cip":
				bit = adIP
			case "ifv":
				bit = adVendorID
			case "car":
				bit = adOperator
			case "ct":
				bit = adNetwork
			case "c":
				bit = adCountry
			case "d":
				bit = adDomain
			default:
				return true
			}
		default:
			return true
		}
	}
	if r.used&bit != 0 {
		return false // Reject repeated aliases, even across query and body.
	}
	r.used |= bit
	if len(value) > 128 {
		return true
	}
	switch {
	case bit == adIP:
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			return true
		}
	case bit == adDomain:
		if !appdb.ValidDomain(strings.ToLower(value)) {
			return true
		}
	case compact && bit == adNetwork:
		if len(value) != 1 || value[0] < '1' || value[0] > '9' {
			return true
		}
	case !adFormats()[bit].MatchString(value):
		return true
	}
	if compact {
		if bit != adVendorID || value != "00000000-0000-0000-0000-000000000000" {
			obj.compact |= bit
		}
		return true
	}
	obj.parts |= bit
	switch bit {
	case adLat, adLon:
		obj.nonzero = obj.nonzero || strings.Trim(value, "-0.") != ""
		if obj.nonzero && obj.parts&(adLat|adLon) == adLat|adLon {
			r.found |= adCoordinates
		}
	case adWidth, adHeight:
		if obj.parts&(adWidth|adHeight) == adWidth|adHeight {
			r.found |= adScreen
		}
	case adIdentifier, adVendorID:
		if value != "00000000-0000-0000-0000-000000000000" {
			r.found |= bit
		}
	default:
		r.found |= bit
	}
	return true
}

func adKey(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func adLiteral(s string) bool {
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~/?=&,+", c)) {
			return false
		}
	}
	return true
}

// Literal fields only. Never search arbitrary paths, decode embedded URLs,
// or accept a partly understood request as evidence of a complete one.
func (r *adRequest) form(raw string) bool {
	var obj adObject
	seen := make(map[string]bool)
	for pair := range strings.SplitSeq(raw, "&") {
		key, value, has := strings.Cut(pair, "=")
		r.count++
		if !has || r.count > 32 || !adKey(key) || strings.ContainsAny(value, "?=") {
			return false
		}
		key = strings.ToLower(key)
		if seen[key] || !r.field(&obj, "", key, value) {
			return false
		}
		seen[key] = true
	}
	r.finish(obj)
	return true
}

// The opening delimiter has been consumed. Bound work across the whole
// request, use exact number text, and never pair values from separate objects.
func (r *adRequest) object(dec *json.Decoder, parent string, depth int) bool {
	if depth > 4 {
		return false
	}
	var obj adObject
	seen := make(map[string]bool)
	for dec.More() {
		r.count++
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || r.count > 32 || !adKey(key) {
			return false
		}
		key = strings.ToLower(key)
		if seen[key] {
			return false
		}
		seen[key] = true
		v, err := dec.Token()
		if err != nil {
			return false
		}
		var value string
		switch v := v.(type) {
		case json.Delim:
			if v != '{' || !r.object(dec, key, depth+1) {
				return false
			}
		case json.Number:
			value = string(v)
		case bool:
			if key == "wiredheadset" || key == "wired_headset" {
				value = strconv.FormatBool(v)
			}
		case string:
			value = v
		}
		if !r.field(&obj, parent, key, value) {
			return false
		}
	}
	end, err := dec.Token()
	r.finish(obj)
	return err == nil && end == json.Delim('}')
}

// Called only for an opted-in outgoing request to a listed hostname. Accept
// one origin-form HTTP/1 message fully contained in the current packet.
func visibleAdFields(payload []byte, host string) AdFields {
	if len(payload) > 4096 || !bytes.HasPrefix(payload, []byte("GET /")) && !bytes.HasPrefix(payload, []byte("POST /")) {
		return 0
	}
	head, body, complete := bytes.Cut(payload, []byte("\r\n\r\n"))
	if !complete || len(body) > 2048 || !appdb.ValidDomain(host) || webName(80, payload) != host {
		return 0
	}
	line, headers, _ := strings.Cut(string(head), "\r\n")
	method, rest, _ := strings.Cut(line, " ")
	target, _, _ := strings.Cut(rest, " ")
	if strings.HasPrefix(target, "//") || !adLiteral(target) {
		return 0
	}
	seen := make(map[string]bool)
	var contentType string
	for line := range strings.SplitSeq(headers, "\r\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !adKey(k) || strings.Contains(k, "_") || len(seen) >= 32 {
			return 0
		}
		for _, c := range v {
			if c != '\t' && (c < 32 || c > 126) {
				return 0
			}
		}
		k = strings.ToLower(k)
		if seen[k] {
			return 0
		}
		seen[k] = true
		v = strings.TrimSpace(v)
		switch k {
		case "content-length":
			if v != strconv.Itoa(len(body)) {
				return 0
			}
		case "content-type":
			media, option, has := strings.Cut(strings.ToLower(v), ";")
			if has && strings.TrimSpace(option) != "charset=utf-8" {
				return 0
			}
			contentType = strings.TrimSpace(media)
			if contentType != "application/json" && contentType != "application/x-www-form-urlencoded" {
				return 0
			}
		case "transfer-encoding", "content-encoding", "content-range", "trailer", "upgrade", "forwarded", "x-forwarded-host":
			return 0
		}
	}
	if method == "POST" && !seen["content-length"] {
		return 0
	}
	path, query, has := strings.Cut(target, "?")
	request := adRequest{host: host, path: path}
	if has && !request.form(query) {
		return 0
	}
	if len(body) == 0 {
		return request.found
	}
	if method != "POST" {
		return 0
	}
	switch contentType {
	case "application/x-www-form-urlencoded":
		if !adLiteral(string(body)) || !request.form(string(body)) {
			return 0
		}
	case "application/json":
		if !utf8.Valid(body) || bytes.IndexByte(body, '\\') >= 0 {
			return 0
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		start, err := dec.Token()
		if err != nil || start != json.Delim('{') || !request.object(dec, "", 1) ||
			len(bytes.Trim(body[dec.InputOffset():], " \t\r\n")) != 0 {
			return 0
		}
	default:
		return 0
	}
	return request.found
}
