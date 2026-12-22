package signature

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestEvents(t *testing.T) {
	rules, e := Compile([]byte(`alert pkthdr any any -> any any (msg:"Length"; decode-event:udp.len_invalid; classtype:protocol-command-decode; sid:17;)
alert dns any any -> any any (msg:"Reserved"; app-layer-event:dns.z_flag_set; classtype:protocol-command-decode; sid:18;)
alert dns any any -> any any (msg:"Direction"; flow:to_client; app-layer-event:dns.not_response; classtype:protocol-command-decode; sid:19;)`), nil)
	if e != nil {
		t.Fatal(e)
	}
	p := Packet{netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4"), 17, 4000, 53, true, make([]byte, 20)}
	check := func(want int) {
		t.Helper()
		got := 0
		rules.Match(p, func(h Hit) { got += h.SID })
		if got != want {
			t.Fatal(got, want)
		}
	}
	check(17)
	binary.BigEndian.PutUint16(p.Transport[4:], 20)
	check(0)
	p.Transport[11] = 64
	check(18)
	p.Transport[11] = 0
	p.SrcPort, p.DstPort = 53, 4000
	check(19)
	if _, err := Compile([]byte(`alert pkthdr any any -> any any (msg:"Unsupported"; decode-event:unsupported; sid:23;)`), nil); err == nil {
		t.Fatal("unimplemented event accepted")
	}
}
func TestResponseBuffers(t *testing.T) {
	fields := httpFields([]byte("HTTP/1.1 200 All Good\r\nServer: Test\r\nContent-Type: text/html\r\n\r\n"))
	for k, v := range map[string]string{"http.server": "Test", "http.stat_msg": "All Good", "http.stat_code": "200", "http.content_type": "text/html"} {
		if string(fields[k]) != v {
			t.Fatal(k)
		}
	}
}

func TestExpression(t *testing.T) {
	rule := func(re string) (*Set, error) {
		return Compile([]byte(`alert udp any any -> any any (msg:"Example"; pcre:"`+re+`"; sid:44;)`), nil)
	}
	s, e := rule(`/^sample-[0-9]{2}/i`)
	if e != nil {
		t.Fatal(e)
	}
	for _, expr := range []string{`/(x)\1/`, `/a/R`, `/(?=a)/`, `/x{1000}/`} {
		if _, e := rule(expr); e == nil {
			t.Fatal(expr)
		}
	}
	for _, body := range []string{"SAMPLE-13", "sample-bb", "prefix-sample-13"} {
		b := append(make([]byte, 8), body...)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		got := false
		s.Match(Packet{Protocol: 17, Ports: true, Transport: b}, func(Hit) { got = true })
		if got != (body == "SAMPLE-13") {
			t.Fatal(body)
		}
	}
}
