package policy

import (
	"testing"
	"time"
)

func TestKinds(t *testing.T) {
	for _, kind := range []string{"local-only", "tracker", "cleartext", "resolver", "upload", "new-service", "new-device", "signature"} {
		var engine Engine
		r := Rule{Enabled: true, Kind: kind, ID: "demo", Value: "example.test", Threshold: 20, WindowMinutes: 10, LearningMinutes: 1}
		missing := Event{Direction: "upload", Port: -1, Partial: true}
		if kind != "signature" && !engine.Evaluate(r, missing).Insufficient {
			t.Fatal(kind)
		}
		v := Event{Device: "TV", Scope: "lan", Tag: "local-only", Direction: "upload", Peer: "192.0.2.1", Port: 53, Protocol: "TCP", Domain: "one.example.test", Service: "example.test", Bytes: "20"}
		if kind == "signature" {
			v.Signature = "test"
		}
		if kind == "new-service" || kind == "new-device" {
			if !engine.Evaluate(r, v).Insufficient {
				t.Fatal(kind)
			}
			v.Device = "another"
			v.At = int64(time.Hour)
		}
		if result := engine.Evaluate(r, v); !result.Match || result.Reason == "" {
			t.Fatal(kind, result)
		}
		if kind == "tracker" {
			v.Domain = "badexample.test"
			if engine.Evaluate(r, v).Match {
				t.Fatal("boundary")
			}
		}
	}
}
func TestQuietDST(t *testing.T) {
	zone, _ := time.LoadLocation("Australia/Sydney")
	r := Route{Zone: "Australia/Sydney", QuietStart: 22, QuietEnd: 7, Mode: "immediate"}
	for _, tc := range []struct {
		m    time.Month
		d, h int
	}{{time.April, 4, 9}, {time.October, 3, 7}} {
		start := time.Date(2026, tc.m, tc.d, 23, 0, 0, 0, zone)
		end := r.Due(start, 4)
		if end.Hour() != 7 || end.Sub(start) != time.Duration(tc.h)*time.Hour {
			t.Fatal(start, end)
		}
	}
	r.Urgent = true
	at := time.Date(2026, 1, 1, 23, 0, 0, 0, zone)
	if !r.Due(at, 5).Equal(at) {
		t.Fatal("urgent override")
	}
}
