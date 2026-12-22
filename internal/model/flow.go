// Package model defines the v1 directional observation, independent of storage.
package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

type Flow struct {
	Dataset    string     `json:"dataset_id"`
	Source     string     `json:"source_id"`
	Epoch      string     `json:"epoch"`
	ID         string     `json:"observation_id"`
	Scope      string     `json:"scope_id"`
	Generation string     `json:"generation"`
	Start      time.Time  `json:"start"`
	End        time.Time  `json:"event_time"`
	Received   time.Time  `json:"received_time"`
	Src        netip.Addr `json:"src"`
	Dst        netip.Addr `json:"dst"`
	Bytes      uint64     `json:"bytes,string"`
	Packets    uint64     `json:"packets,string"`
	Version    int        `json:"version"`
	Kind       string     `json:"kind"`
	Protocol   uint8      `json:"protocol"`
	Counter    string     `json:"counter_kind"`
	Basis      string     `json:"basis"`
	Zero       bool       `json:"zero_origin"`
	Final      bool       `json:"final"`
	Sampled    bool       `json:"sampled"`
	SrcPort    *uint16    `json:"src_port,omitempty"`
	DstPort    *uint16    `json:"dst_port,omitempty"`
	Interface  string     `json:"interface,omitempty"`
	VLAN       *uint16    `json:"vlan,omitempty"`
}

var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

func Time(s string) (time.Time, error) {
	if timestamp.MatchString(s) {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err == nil && time.Unix(0, t.UnixNano()).Equal(t) {
			return t, nil
		}
	}
	return time.Time{}, errors.New("expected UTC RFC3339 with Z in Unix nanosecond range")
}

func ValidID(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 128
}

var required = []string{"dataset_id", "source_id", "epoch", "observation_id", "scope_id", "generation", "start", "event_time", "received_time", "src", "dst", "bytes", "packets", "version", "kind", "protocol", "counter_kind", "basis", "zero_origin", "final", "sampled"}

// Check the exact key set and primitive types before decoding into Go fields.
// encoding/json alone accepts case aliases, repeated keys and null scalars.
func validate(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	seen := make(map[string]bool, 25)
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := k.(string)
		if !ok || seen[key] {
			return errors.New("duplicate or invalid field")
		}
		seen[key] = true
		v, err := d.Token()
		if err != nil {
			return err
		}
		if v == nil {
			return errors.New("null field")
		}
		s, _ := v.(string)
		switch key {
		case "dataset_id", "source_id", "epoch", "observation_id", "scope_id", "generation", "interface":
			if !ValidID(s) {
				return fmt.Errorf("%s must be 1–128 characters", key)
			}
		case "start", "event_time", "received_time":
			if _, err := Time(s); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		case "bytes", "packets":
			if _, err := strconv.ParseUint(s, 10, 64); err != nil || len(s) > 1 && s[0] == '0' {
				return fmt.Errorf("%s must be a canonical uint64 string", key)
			}
		case "version", "kind", "src", "dst", "protocol", "counter_kind", "basis", "zero_origin", "final", "sampled", "src_port", "dst_port", "vlan":
		default:
			return errors.New("unknown flow field")
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	for _, k := range required {
		if !seen[k] {
			return fmt.Errorf("missing %s", k)
		}
	}
	return nil
}

func Decode(data []byte, dataset string) (Flow, error) {
	var f Flow
	if err := validate(data); err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, errors.New("invalid field type, address or numeric range")
	}
	switch {
	case f.Dataset != dataset:
		return f, errors.New("dataset mismatch")
	case f.Version != 1 || f.Kind != "flow":
		return f, errors.New("expected v1 flow")
	case f.Start.After(f.End):
		return f, errors.New("start after event_time")
	case !f.Src.IsValid() || !f.Dst.IsValid() || f.Src.Zone() != "" || f.Dst.Zone() != "" || f.Src.BitLen() != f.Dst.BitLen():
		return f, errors.New("invalid or mixed address families")
	case f.VLAN != nil && *f.VLAN > 4094:
		return f, errors.New("invalid VLAN")
	case f.Protocol != 6 && f.Protocol != 17 && f.Protocol != 132 && f.Protocol != 33 && (f.SrcPort != nil || f.DstPort != nil):
		return f, errors.New("ports unsupported for protocol")
	case f.Basis != "ip" && f.Basis != "link" && f.Basis != "unknown":
		return f, errors.New("invalid basis")
	case f.Counter != "delta" && f.Counter != "cumulative" && f.Counter != "provisional":
		return f, errors.New("invalid counter_kind")
	case f.Sampled:
		return f, errors.New("sampled flows unsupported")
	}
	return f, nil
}

func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (f Flow) Digest() string {
	f.Received = time.Time{}
	return digest(f)
}
func (f Flow) SeriesKey() string {
	return digest([]any{f.Source, f.Epoch, f.Scope, f.Interface, f.VLAN, f.Generation, f.Src, f.Dst, f.Protocol, f.SrcPort, f.DstPort, f.Basis})
}
