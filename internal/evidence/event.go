package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"wirehound/internal/model"
)

type Event struct {
	Kind, Scope, Client, Peer, Start, Stop, Label, Method string
	TTL, Confidence                                       int
}

func (e *Event) Validate() (int64, int64, error) {
	bad := errors.New("invalid evidence scope, method, address, validity interval or label")
	start, err := model.Time(e.Start)
	if err != nil || !model.ValidID(e.Scope) || !model.ValidID(e.Method) || !model.ValidID(e.Label) || e.Confidence < 0 || e.Confidence > 100 {
		return 0, 0, bad
	}
	if e.Client != "" {
		a, err := netip.ParseAddr(e.Client)
		if err != nil {
			return 0, 0, bad
		}
		e.Client = a.String()
	}
	if e.Peer != "" {
		a, err := netip.ParseAddr(e.Peer)
		if err != nil {
			return 0, 0, bad
		}
		e.Peer = a.String()
	}
	stop, err := model.Time(e.Stop)
	switch e.Kind {
	case "dns":
		if e.Client == "" || e.Peer == "" || e.TTL <= 0 || e.TTL > 604800 {
			return 0, 0, bad
		}
		e.Label = strings.ToLower(strings.TrimSuffix(e.Label, "."))
		if e.Label == "" {
			return 0, 0, bad
		}
		stop = start.Add(time.Duration(e.TTL) * time.Second)
		err = nil
	case "lease", "fingerprint", "tag":
		if e.Client == "" || e.Peer != "" {
			return 0, 0, bad
		}
	case "service", "category", "country":
		if e.Peer == "" {
			return 0, 0, bad
		}
	default:
		return 0, 0, bad
	}
	if err != nil || stop.UnixNano() <= start.UnixNano() {
		return 0, 0, bad
	}
	return start.UnixNano(), stop.UnixNano(), nil
}

type Alert struct {
	Protocol  string  `json:"proto"`
	DstPort   *uint16 `json:"dest_port"`
	Timestamp string
	Kind      string      `json:"event_type"`
	Src       string      `json:"src_ip"`
	Dst       string      `json:"dest_ip"`
	Flow      json.Number `json:"flow_id"`
	Alert     struct {
		ID        int64 `json:"signature_id"`
		Rev       int
		Signature string
		Severity  int
		Action    string
	}
	Verdict struct{ Action string }
}

func ParseAlert(raw []byte) (Alert, time.Time, error) {
	var a Alert
	// Accept raw EVE JSON or a single syslog prefix before the JSON object.
	if i := bytes.IndexByte(raw, '{'); i >= 0 && i <= 512 {
		raw = raw[i:]
	}
	err := json.Unmarshal(raw, &a)
	// Suricata writes compact offsets (+0000). Avoid creating a failed
	// RFC3339 parse and its error for every alert on the live pipe.
	layout := time.RFC3339Nano
	if i := len(a.Timestamp) - 5; i >= 0 && (a.Timestamp[i] == '+' || a.Timestamp[i] == '-') {
		layout = "2006-01-02T15:04:05.999999999-0700"
	}
	t, e := time.Parse(layout, a.Timestamp)
	src, x := netip.ParseAddr(a.Src)
	dst, y := netip.ParseAddr(a.Dst)
	if err != nil || e != nil || x != nil || y != nil || a.Kind != "alert" || len(a.Protocol) > 32 || a.Alert.ID <= 0 || len(a.Alert.Signature) == 0 || len(a.Alert.Signature) > 1024 || len(a.Alert.Action)+len(a.Verdict.Action) > 128 || !time.Unix(0, t.UnixNano()).Equal(t) {
		return a, t, errors.New("invalid EVE alert")
	}
	a.Src = src.String()
	a.Dst = dst.String()
	return a, t.UTC(), nil
}
