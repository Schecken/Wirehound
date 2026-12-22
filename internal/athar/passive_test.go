package athar

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestPassive(t *testing.T) {
	raw, e := os.ReadFile("../../contracts/passive-example.yaml")
	if e != nil {
		t.Fatal(e)
	}
	r, e := Compile(string(raw))
	if e != nil {
		t.Fatal(e)
	}
	body := "<title>Kitchen   &amp; display</title>"
	message := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: Sample/2\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	chunk := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: Sample/2\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", body[:10], len(body)-10, body[10:])
	if Observe([]byte(chunk), []*Rule{r}) != r {
		t.Fatal("chunked response")
	}
	for _, bad := range []string{chunk[:len(chunk)-1], strings.Replace(chunk, "Transfer-Encoding", "Content-Length: 2\r\nTransfer-Encoding", 1), strings.Replace(chunk, "A\r\n", "1fff\r\n", 1), strings.Replace(chunk, "0\r\n\r\n", "0\r\nTrailer: hidden\r\n\r\n", 1)} {
		if Observe([]byte(bad), []*Rule{r}) != nil {
			t.Fatal("ambiguous or incomplete framing")
		}
	}
	if Observe([]byte(message), []*Rule{r}) != r {
		t.Fatal("missing passive match")
	}
	for _, s := range []string{message[:len(message)-1], strings.Replace(message, "Server:", "X-Preview: enabled\r\nServer:", 1), strings.Replace(message, "200", "404", 1)} {
		if Observe([]byte(s), []*Rule{r}) != nil {
			t.Fatal("unexpected match")
		}
	}
	if Observe([]byte(message), []*Rule{r, r}) != nil {
		t.Fatal("ambiguous match")
	}
	for _, s := range []string{
		strings.Replace(string(raw), "protocol: http", "protocol: http\n  unsupported_constraint: true", 1),
		strings.Replace(string(raw), "http.title|contains: 'Kitchen & Display'", "http.title|re: '(Kitchen|Display){999}'", 1),
		string(raw) + "\nprobes: {}\n", string(raw) + "\n---\nname: second", string(raw) + "\nauthor: repeated", strings.Replace(string(raw), "expect: no_match", "expect: match", 1), strings.Replace(string(raw), "not exclude", "not missing", 1), strings.Replace(string(raw), "tls: none", "tls: required", 1), strings.Replace(string(raw), "http.title|contains", "http.title|bogus", 1)} {
		if _, err := Compile(s); err == nil {
			t.Fatal("unsafe or unsupported rule accepted")
		}
	}
}
