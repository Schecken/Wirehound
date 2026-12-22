package athar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/net/html"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Observe accepts a single bounded response prefix from a local service.
// Missing pieces must not turn into successful negative body selections.
func Observe(data []byte, rules []*Rule) *Rule {
	if len(rules) == 0 || len(data) > 8192 || !bytes.HasPrefix(data, []byte("HTTP/1.")) {
		return nil
	}
	header, body, ok := bytes.Cut(data, []byte("\r\n\r\n"))
	if !ok {
		return nil
	}
	lines := strings.Split(string(header), "\r\n")
	if len(lines) > 100 {
		return nil
	}
	status := strings.Fields(lines[0])
	if len(status) < 2 || (status[0] != "HTTP/1.0" && status[0] != "HTTP/1.1") || len(status[1]) != 3 {
		return nil
	}
	code, e := strconv.Atoi(status[1])
	if e != nil || code < 100 || code > 599 {
		return nil
	}
	f := Fields{"http.status_code": {status[1]}, "http.headers_raw": {string(header) + "\r\n\r\n"}}
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.TrimSpace(name) != name {
			return nil
		}
		k := "http.headers." + strings.ToLower(name)
		f[k] = append(f[k], strings.TrimSpace(value))
	}
	body, complete := responseBody(f, body)
	if complete {
		sum := sha256.Sum256(body)
		f["http.body.sha256"] = []string{hex.EncodeToString(sum[:])}
		f["http.body"] = []string{string(body)}
		z := html.NewTokenizer(bytes.NewReader(body))
		for {
			kind := z.Next()
			if kind == html.ErrorToken {
				break
			}
			if kind == html.StartTagToken {
				tag, _ := z.TagName()
				if string(tag) == "title" && z.Next() == html.TextToken {
					f["http.title"] = []string{strings.Join(strings.Fields(string(z.Text())), " ")}
					break
				}
			}
		}
	}
	var match *Rule
	for _, r := range rules {
		if r.body && !complete {
			continue
		}
		if r.match(f) {
			if match != nil {
				return nil
			}
			match = r
		}
	}
	return match
}

// responseBody only exposes a complete, unencoded HTTP message. A missing
// terminator cannot satisfy a negative body or title condition. The caller
// caps the entire response at 8 KiB. Reject trailers and chunk extensions.
func responseBody(f Fields, b []byte) ([]byte, bool) {
	lengths, te := f["http.headers.content-length"], f["http.headers.transfer-encoding"]
	if len(f["http.headers.content-encoding"]) != 0 {
		return nil, false
	}
	if len(lengths) == 1 && len(te) == 0 {
		n, err := strconv.ParseUint(lengths[0], 10, 14)
		if err != nil || n > uint64(len(b)) {
			return nil, false
		}
		return b[:n], utf8.Valid(b[:n])
	}
	if len(lengths) != 0 || len(te) != 1 || !strings.EqualFold(te[0], "chunked") {
		return nil, false
	}
	result := make([]byte, 0, len(b))
	for i := 0; i <= 128; i++ {
		size, rest, ok := bytes.Cut(b, []byte("\r\n"))
		if !ok || len(size) > 8 {
			return nil, false
		}
		n, e := strconv.ParseUint(string(size), 16, 14)
		if e != nil || n+2 > uint64(len(rest)) || rest[n] != '\r' || rest[n+1] != '\n' {
			return nil, false
		}
		if n == 0 {
			return result, utf8.Valid(result)
		}
		result = append(result, rest[:n]...)
		b = rest[n+2:]
	}
	return nil, false
}
