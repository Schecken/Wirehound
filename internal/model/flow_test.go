package model

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSchema(t *testing.T) {
	data, err := os.ReadFile("../../contracts/flow.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	row := strings.Split(string(data), "\n")[0]
	f, err := Decode([]byte(row), "demo")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Required   []string
		Properties map[string]any
	}
	b, _ := os.ReadFile("../../contracts/flow.schema.json")
	if err = json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	for _, key := range spec.Required {
		var fields map[string]any
		json.Unmarshal([]byte(row), &fields)
		delete(fields, key)
		b, _ := json.Marshal(fields)
		if _, err = Decode(b, "demo"); err == nil {
			t.Error("missing", key)
		}
	}
	for _, variant := range []string{row + "{}", row[:len(row)-1] + ",\"kind\":\"flow\"}", row[:len(row)-1] + ",\"other\":true}", row[:len(row)-1] + ",\"vlan\":4095}", row[:len(row)-1] + ",\"interface\":null}", strings.Replace(row, "sampled", "Sampled", 1)} {
		if _, err := Decode([]byte(variant), "demo"); err == nil {
			t.Error("bad object accepted")
		}
	}
	for _, pair := range [][2]string{{"600", "0600"}, {"600", "18446744073709551616"}, {"00:00:00Z", "00:00:03Z"}, {"2026", "9999"}, {"01Z", "01+00:00"}, {"01Z", "01.1234567890Z"}, {"50001", "65536"}, {"\"protocol\": 6", "\"protocol\": 1"}, {"\"protocol\": 6", "\"protocol\": 256"}, {"192.168.1.20", "2001:db8::1"}, {"192.168.1.20", ""}, {"\"sampled\": false", "\"sampled\": true"}, {"\"600\"", "600"}, {"demo", "mismatch"}, {"fixture", strings.Repeat("a", 129)}} {
		if _, err := Decode([]byte(strings.Replace(row, pair[0], pair[1], 1)), "demo"); err == nil {
			t.Error("accepted", pair)
		}
	}
	changed, err := Decode([]byte(strings.Replace(row, "02Z", "03Z", 1)), "demo")
	if err != nil || changed.Digest() != f.Digest() {
		t.Fatal("receiver metadata", err)
	}
}
