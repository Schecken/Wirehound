package passive

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	fieldHost = "ads.example.test"
	fieldID   = "11111111-2222-4333-8444-555555555555"
	formType  = "application/x-www-form-urlencoded"
)

func fieldGET(query string) string {
	return "GET /event?" + query + " HTTP/1.1\r\nHost: " + fieldHost + "\r\n\r\n"
}

func fieldPOST(media, body string) string {
	return fmt.Sprintf("POST /event HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", fieldHost, media, len(body), body)
}

func TestVisibleAdFields(t *testing.T) {
	all := []string{"Coordinates", "Advertising ID", "App bundle", "Device model", "OS version", "Screen size", "Language",
		"Vendor ID", "IP address", "Network operator", "Connection type", "Time zone", "Battery status", "Screen brightness",
		"Wired headset", "Audio volume", "CPU count", "Boot time", "Free memory", "Total memory", "Free storage", "Country code",
		"Event timestamp", "Domain field", "Analytics client ID", "Measurement ID", "Event name", "Publisher ID"}
	if !slices.Equal((^AdFields(0)).Names(), all) || AdFields(0xf0000000).Names() != nil || AdFields(0).Names() != nil {
		t.Fatal("field names escaped the closed enumeration")
	}
	nested := `{"device":{"geo":{"lat":12.5,"lon":"-2"},"osVersion":"14.1","model":"Sample 12","language":"en-AU","screenWidth":320,"screenHeight":640},"app":{"bundle":"test.example.sample"},"advertisingTrackingId":"` + fieldID + `"}`
	tests := []struct {
		request string
		want    AdFields
	}{
		{fieldGET("latitude=-90.000&LONGITUDE=180"), adCoordinates},
		{fieldGET("lng=-0.5&lat=0"), adCoordinates},
		{fieldGET("appBundle=test.example.app&deviceModel=Sample-8&osVersion=15&deviceLanguage=de"), adBundle | adModel | adOS | adLanguage},
		{fieldPOST(formType, "screen_width=1080&screen_height=1920&GAID="+fieldID), adScreen | adIdentifier},
		{fieldPOST(formType, "aaid="+fieldID+"&longitude=1.1&latitude=2"), adCoordinates | adIdentifier},
		{fieldPOST("application/json; charset=UTF-8", nested), 0x7f},
		{fieldPOST("application/json", `{"mobile":{"device":{"geo":{"lat":"0.00","lon":120.25}}},"ignored":false}`), adCoordinates},
		{"GET /?IDFA=" + fieldID + " HTTP/1.0\r\nHOST: ADS.EXAMPLE.TEST.:80\r\n\r\n", adIdentifier},
	}
	for i, tc := range tests {
		got := visibleAdFields([]byte(tc.request), fieldHost)
		if got != tc.want {
			t.Errorf("fixture %d got bit mask %d want %d", i, got, tc.want)
		}
	}
}

func TestVisibleAdDeviceContext(t *testing.T) {
	const exchange = "o.isx.unity3d.com"
	const config = "configv2.unityads.unity3d.com"
	const context = `{"vendorIdentifier":"` + fieldID + `","connectionType":"wifi","networkOperator":"Example","osVersion":"16.2","wiredHeadset":false,"volume":0.25,"cpuCount":4,"systemBootTime":1800000000,"batteryStatus":2,"screenBrightness":0.75,"freeMemory":512,"totalMemory":4096,"timeZone":"Australia/Sydney","deviceFreeSpace":8192}`
	const compact = `{"c":"AU","cip":"192.0.2.9","sip":"192.0.2.4","d":"test.example.net","ifv":"` + fieldID + `","car":"Example","ct":"2","uc":false}`
	const characteristics = adVendorID | adNetwork | adOperator | adOS | adHeadset | adCores | adBoot | adBattery | adBrightness | adFreeMemory | adMemory | adZone | adFreeSpace
	for i, tc := range []struct {
		host string
		body string
		want AdFields
	}{
		{config, context, characteristics | adVolume},
		{fieldHost, context, characteristics}, // generic volume can also mean an order quantity
		{exchange, compact, adCountry | adIP | adDomain | adVendorID | adOperator | adNetwork},
		{config, `{"eventTimeStamp":1800000000123,"uc":true}`, adEventTime},
		{fieldHost, compact, 0},
		{"x." + exchange, compact, 0},
		{exchange, `{"nested":` + compact + `}`, 0},
		{exchange, `{"cip":"192.0.2.7"}`, 0},
		{exchange, `{"c":"AU","d":"test.example.net","uc":1}`, 0},
		{exchange, `{"cip":"192.0.2.7","lat":12,"lon":13}`, adIP | adCoordinates},
		{exchange, `{"ifv":"00000000-0000-0000-0000-000000000000","cip":"192.0.2.7"}`, 0},
		{exchange, `{"ifv":"` + fieldID + `","idfv":"` + fieldID + `","lat":1,"lon":2}`, 0},
		{fieldHost, `{"vendorIdentifier":"00000000-0000-0000-0000-000000000000","idfa":"` + fieldID + `"}`, adIdentifier},
		{fieldHost, `{"device":{"ipv6":"2001:db8::22"},"idfv":"` + fieldID + `"}`, adIP | adVendorID},
		{fieldHost, `{"ip":"192.0.2.9","sip":"192.0.2.3","client_ip":"999.0.0.1","volume":1,"status":3,"id":"` + fieldID + `"}`, 0},
		{fieldHost, `{"client_ip":"0.0.0.0","vendorIdentifier":"test","wiredHeadset":7,"screenBrightness":11,"batteryStatus":21,"audioVolume":-0.1,"cpuCount":0,"timeZone":"no zone","systemBootTime":1}`, 0},
		{fieldHost, `{"screenBrightness":1.01,"connectionType":"abc","operator":"Example","storage":4096,"deviceFreeSpace":-1}`, 0},
	} {
		request := strings.Replace(fieldPOST("application/json", tc.body), fieldHost, tc.host, 1)
		if got := visibleAdFields([]byte(request), tc.host); got != tc.want {
			t.Errorf("device fixture %d got %v want %v", i, got.Names(), tc.want.Names())
		}
	}
}

func TestVisibleAdFieldsRejectUncertainData(t *testing.T) {
	for i, query := range []string{
		"lat=1", "lon=1", "lat=0&lon=-0.00", "lat=90.000000000000001&lon=1", "lat=1&lon=-180.01",
		"lat=NaN&lon=3", "lat=1e-2&lon=3", "lat=12&latitude=11&lon=1", "lat=1&lon=2&lng=3",
		"id=" + fieldID, "user_id=" + fieldID, "idfa=00000000-0000-0000-0000-000000000000",
		"gaid=bad", "aaid=" + fieldID + "x", "idfa=" + fieldID + "&IDFA=" + fieldID,
		"bundle=app.example&model=Phone3&language=en", "deviceModel=unknown&osVersion=0&deviceLanguage=none",
		"appBundle=no-dot&screenWidth=320", "screenWidth=0&screenHeight=1920",
		"redirect=lat%3D1%26lon%3D2", "q=abc?lat=1&lon=2", "lat=1&lon=2#fragment",
	} {
		if visibleAdFields([]byte(fieldGET(query)), fieldHost) != 0 {
			t.Errorf("accepted ambiguous query fixture %d", i)
		}
	}
	for i, body := range []string{
		`{"a":{"lat":12},"b":{"lon":4}}`, `{"lat":1,"geo":{"lon":3}}`,
		`{"lat":0,"lon":0}`, `{"lat":1,"lon":1,"Lat":1}`, `{"lat":1,"lon":2,"other":1,"other":1}`,
		`{"lat":1,"lon":1}{}`, `{"lat":1,"lon":1,}`, `{"\u006cat":1,"lon":2}`,
		`{"a":{"b":{"c":{"d":{"lat":1,"lon":2}}}}}`, `[{"lat":1,"lon":2}]`,
		`{"lat":1,"lon":2,"arr":[]}`, `{"note":"lat=1&lon=2"}`,
		`{"id":"` + fieldID + `"}`, `{"device":{"model":null},"osVersion":false}`,
	} {
		if visibleAdFields([]byte(fieldPOST("application/json", body)), fieldHost) != 0 {
			t.Errorf("accepted ambiguous JSON fixture %d", i)
		}
	}
}

func TestVisibleAdFieldsRejectBadFraming(t *testing.T) {
	get := fieldGET("lat=1&lon=2")
	post := fieldPOST(formType, "lat=1&lon=2")
	header := func(line string) string {
		return strings.Replace(get, "\r\n\r\n", "\r\n"+line+"\r\n\r\n", 1)
	}
	tooMany := "lat=1&lon=2"
	for i := range 31 {
		tooMany += fmt.Sprintf("&k%d=v", i)
	}
	for i, request := range []string{
		get + get, "HTTP/1.1 200 OK\r\n\r\n" + get, strings.Replace(get, "GET /", "GET //", 1),
		strings.Replace(get, "/event", "http://other.example.test/event", 1),
		strings.Replace(get, fieldHost, "other.example.test", 1), strings.Replace(get, "Host:", "Host :", 1),
		header("Host: " + fieldHost), header("HOST: other.example.test"), header("X-Forwarded-Host: other.example.test"),
		header("Content-Length: 1"), header("Content-Length: 0\r\ncontent-length: 0"), header("Transfer-Encoding: chunked"),
		header("Content-Encoding: gzip"), header("Content-Encoding : deflate"), header(" folded: value"),
		strings.Replace(get, "GET ", "POST ", 1), header("Content-Type: not-a-media-type"),
		header("X-Note: a\nb"), header("X-Note: " + strings.Repeat("a", 4096)),
		strings.Replace(post, "Content-Length:", "X-Length:", 1), post + "x",
		fieldPOST("text/plain", "lat=1&lon=2"), fieldPOST(formType, "lat=1&lon=2&x=\x00"),
		fieldPOST(formType, "lat=1&lon=2&x="+strings.Repeat("a", 2048)), fieldGET(tooMany),
		strings.Replace(fieldPOST(formType, "lon=2"), "/event", "/event?lat=1", 1),
		strings.Replace(post, "/event", "/event?latitude=1", 1),
	} {
		if visibleAdFields([]byte(request), fieldHost) != 0 {
			t.Errorf("accepted invalid request fixture %d", i)
		}
	}
	if visibleAdFields(fixtureHello(fieldHost), fieldHost) != 0 {
		t.Fatal("treated encrypted traffic as HTTP")
	}
	for _, message := range []string{get, post, fieldPOST("application/json", `{"lat":2,"lon":1}`)} {
		for end := 0; end < len(message); end++ {
			if visibleAdFields([]byte(message[:end]), fieldHost) != 0 {
				t.Fatal("accepted an incomplete request")
			}
		}
	}
}

func TestGoogleAdFields(t *testing.T) {
	const ga = "www.google-analytics.com"
	const pub = "pagead2.googlesyndication.com"
	const event = "/g/collect?cid=111.222&tid=G-TEST123456&en=page_view"
	const script = "/pagead/js/adsbygoogle.js?client=ca-pub-1234567890123456"
	for _, tc := range []struct {
		host, path string
		want       AdFields
	}{
		{ga, event, adClient | adMeasurement | adEvent}, {"region1.google-analytics.com", event, adClient | adMeasurement | adEvent},
		{pub, script, adPublisher}, {ga, script, 0}, {pub, event, 0}, {ga + ".example", event, 0},
		{ga, event + "&cid=1.2", 0}, {ga, "/g/collect?cid=secret&tid=wrong&en=123", 0},
		{ga, "/other?cid=111.222&en=page_view", 0}, {pub, script + "1", 0},
	} {
		payload := []byte("GET " + tc.path + " HTTP/1.1\r\nHost: " + tc.host + "\r\n\r\n")
		if got := visibleAdFields(payload, tc.host); got != tc.want {
			t.Errorf("%s %s: %v want %v", tc.host, tc.path, got.Names(), tc.want.Names())
		}
	}
}
