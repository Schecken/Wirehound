package main

import (
	"testing"
	"time"
)

func TestPiHole(t *testing.T) {
	var q query
	t0 := time.Unix(100, 0)
	for _, v := range []struct {
		line string
		ok   bool
	}{
		{"reply radio.example is 203.0.113.7", false},
		{"query[A] radio.example from 10.0.0.5", false},
		{"forwarded radio.example to 10.0.0.2", false},
		{"reply radio.example is 203.0.113.7", true},
		{"cached radio.example is 203.0.113.8", true},
		{"cached radio.example is 0.0.0.0", false},
		{"query[AAAA] radio.example from 10.0.0.5", false},
		{"reply radio.example is 203.0.113.7", false},
		{"reply radio.example is 2001:db8::7", true},
		{"cached radio.example is 2001:db8::8", true},
		{"query[A] other.example from 10.0.0.6", false},
		{"reply radio.example is 203.0.113.7", false},
		{"query[A] radio.example from 10.0.0.5", false},
		{"reply radio.example is <CNAME>", false},
		{"reply alias.example is 203.0.113.7", false},
		{"query[A] radio.example from 10.0.0.5", false},
	} {
		a, ok := q.parse("Dec 10 11:00:00 dnsmasq[123]: "+v.line, t0)
		if ok != v.ok || ok && (a.Client.String() != "10.0.0.5" || a.Name != "radio.example") {
			t.Fatal(v, a)
		}
	}
	if _, ok := q.parse("Dec 10 11:00:03 dnsmasq[123]: reply radio.example is 203.0.113.7", t0.Add(3*time.Second)); ok {
		t.Fatal("expired")
	}
}
