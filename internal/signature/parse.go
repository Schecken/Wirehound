// Package signature implements a strict, alert-only subset of Suricata packet rules.
package signature

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
	"wirehound/internal/boundedregex"
)

const MaxBytes = 256 << 10
const MaxRules = 256
const SnapLen = 2048

type addr struct {
	kind   string
	prefix netip.Prefix
	neg    bool
}
type port struct{ lo, hi int }
type endpoint struct {
	ip   addr
	port port
}
type Rule struct {
	hint                uint16 // folded payload pair + 1, zero disables the prefilter
	SID, Rev, Priority  int
	Message             string
	proto               int
	src, dst            endpoint
	both                bool
	parts               []condition
	stream, established bool
	direction, event    string
	itype, icode, size  int
}
type condition struct {
	re                 *regexp.Regexp
	buffer             string
	pattern            []byte
	nocase, start, end bool
	offset, depth      int
}
type Set struct {
	prefilter            bool
	tracked              bool
	events, dnsDirection bool
	rules                []Rule
	home                 []netip.Prefix
}

func (s *Set) Count() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

func Compile(raw []byte, home []netip.Prefix) (*Set, error) {
	if len(raw) > MaxBytes || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("expected UTF-8 rules up to 256 KiB")
	}
	s := &Set{home: append([]netip.Prefix(nil), home...)}
	seen := map[int]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 4096 || len(s.rules) >= MaxRules {
			return nil, fmt.Errorf("line %d: maximum 4096 bytes per line and %d rules", i+1, MaxRules)
		}
		r, err := parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if seen[r.SID] {
			return nil, fmt.Errorf("line %d: duplicate SID %d", i+1, r.SID)
		}
		seen[r.SID] = true
		s.dnsDirection = s.dnsDirection || r.proto == 17 && r.direction != ""
		s.events = s.events || r.event != ""
		s.tracked = s.tracked || r.stream || r.established || r.direction != "" && r.proto == 6
		if !r.stream {
			for _, c := range r.parts {
				if c.buffer == "" && len(c.pattern) >= 2 {
					r.hint = pairIndex(c.pattern[0], c.pattern[1]) + 1
					s.prefilter = true
					break
				}
			}
		}
		s.rules = append(s.rules, r)
	}
	if s.Count() == 0 {
		return nil, errors.New("no enabled alert rules")
	}
	s.prefilter = s.prefilter && len(s.rules) >= 16
	return s, nil
}
func number(v string, max uint64) (int, error) {
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil || n > max || n > uint64(^uint(0)>>1) {
		return 0, errors.New("invalid numeric option")
	}
	return int(n), nil
}
func parseEndpoint(a, p string) (endpoint, error) {
	var e endpoint
	e.ip.neg = strings.HasPrefix(a, "!")
	a = strings.TrimPrefix(a, "!")
	switch a {
	case "any", "$HOME_NET", "$EXTERNAL_NET":
		e.ip.kind = a
	default:
		if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
			e.ip.prefix = netip.PrefixFrom(ip, ip.BitLen())
		} else {
			prefix, err := netip.ParsePrefix(a)
			if err != nil {
				return e, errors.New("unsupported address or variable")
			}
			e.ip.prefix = prefix.Masked()
		}
	}
	if p == "any" {
		e.port = port{0, 65535}
		return e, nil
	}
	l, h, ok := strings.Cut(p, ":")
	if !ok {
		h = l
	}
	if l == "" {
		l = "0"
	}
	if h == "" {
		h = "65535"
	}
	lo, err := number(l, 65535)
	hi, er := number(h, 65535)
	if err != nil || er != nil || lo > hi || p == ":" {
		return e, errors.New("invalid port or port range")
	}
	e.port = port{lo, hi}
	return e, nil
}

func parse(line string) (r Rule, err error) {
	r.Rev, r.Priority, r.itype, r.icode, r.size = 1, 3, -1, -1, -1
	head, body, ok := strings.Cut(line, "(")
	f := strings.Fields(head)
	if !ok || !strings.HasSuffix(body, ")") || len(f) != 7 || f[0] != "alert" || (f[4] != "->" && f[4] != "<>") {
		return r, errors.New("expected an alert header with -> or <> and one options block")
	}
	r.both = f[4] == "<>"
	r.proto, ok = map[string]int{"pkthdr": -1, "ip": -1, "icmp": 1, "tcp": 6, "udp": 17, "icmpv6": 58, "http": 6, "dns": 17}[f[1]]
	if !ok {
		return r, errors.New("unsupported protocol")
	}
	if r.proto != 6 && r.proto != 17 && (f[3] != "any" || f[6] != "any") {
		return r, errors.New("ports require tcp or udp")
	}
	if r.src, err = parseEndpoint(f[2], f[3]); err != nil {
		return r, err
	}
	if r.dst, err = parseEndpoint(f[5], f[6]); err != nil {
		return r, err
	}
	opts, err := options(strings.TrimSuffix(body, ")"))
	if err != nil {
		return r, err
	}
	seen := map[string]bool{}
	var buffer string
	var part *condition
	for _, opt := range opts {
		k, v, has := strings.Cut(opt, ":")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "content" || k == "pcre" {
			if len(r.parts) >= 8 {
				return r, errors.New("at most eight content clauses")
			}
			for _, name := range []string{"content", "nocase", "offset", "depth", "startswith", "endswith"} {
				delete(seen, name)
			}
		}
		if seen[k] {
			return r, fmt.Errorf("duplicate or unsupported repeated keyword %.40s", k)
		}
		seen[k] = true
		switch k {
		case "decode-event":
			if f[1] != "pkthdr" || !decoderEvents[v] {
				return r, errors.New("unsupported decoder event")
			}
			r.event = v
		case "app-layer-event":
			if f[1] != "dns" || !dnsEvents[v] {
				return r, errors.New("unsupported application event")
			}
			r.event = v
		case "classtype":
			if v != "protocol-command-decode" {
				return r, errors.New("unsupported classification")
			}
		case "msg":
			r.Message, err = unquote(v, false)
		case "sid":
			r.SID, err = number(v, 1<<32-1)
		case "rev":
			r.Rev, err = number(v, 1<<32-1)
		case "priority":
			r.Priority, err = number(v, 255)
		case "flow":
			for _, flag := range strings.Split(v, ",") {
				switch strings.TrimSpace(flag) {
				case "no_stream", "stateless":
					seen["packet-only"] = true
				case "only_stream":
					r.stream = true
				case "established":
					r.established = true
				case "to_server", "to_client":
					if r.direction != "" {
						return r, errors.New("conflicting flow direction")
					}
					r.direction = strings.TrimSpace(flag)
				default:
					return r, errors.New("unsupported flow condition")
				}
			}
		case "http.protocol", "http.accept", "http.accept_enc", "http.accept_lang", "http.connection", "http.content_len", "http.location", "http.referer",
			"http.stat_code", "http.stat_msg", "http.server", "http.host.raw", "http.request_line", "http.response_line", "http.content_type", "http.method", "http.uri.raw", "http.host", "http.user_agent", "dns.query":
			if has || buffer != "" && part == nil {
				return r, errors.New("invalid sticky buffer")
			}
			if k == "dns.query" {
				if r.proto != 17 {
					return r, errors.New("DNS queries require UDP")
				}
			} else {
				if r.proto != 6 {
					return r, errors.New("HTTP requires TCP")
				}
				r.stream = true
			}
			buffer = k
			part = nil
		case "metadata", "reference":
			if v == "" {
				return r, errors.New("empty metadata")
			}
		case "itype", "icode":
			if r.proto != 1 && r.proto != 58 {
				return r, errors.New("ICMP keyword on non-ICMP rule")
			}
			if k == "itype" {
				r.itype, err = number(v, 255)
			} else {
				r.icode, err = number(v, 255)
			}
		case "dsize":
			r.size, err = number(v, 65535)
		case "pcre":
			re, e := compileExpression(v)
			if e != nil {
				return r, e
			}
			r.parts = append(r.parts, condition{buffer: buffer, re: re})
			part = &r.parts[len(r.parts)-1]
		case "content":
			var val string
			val, err = unquote(v, true)
			r.parts = append(r.parts, condition{pattern: []byte(val), buffer: buffer})
			part = &r.parts[len(r.parts)-1]
		case "depth", "offset", "startswith", "endswith", "nocase":
			if part == nil || part.re != nil {
				return r, errors.New("content modifier without preceding content")
			}
			if k == "depth" {
				part.depth, err = number(v, SnapLen)
				if part.depth == 0 {
					return r, errors.New("expected positive depth")
				}
			} else if k == "offset" {
				part.offset, err = number(v, SnapLen)
			} else {
				if has {
					return r, errors.New("unexpected content modifier value")
				}
				part.start, part.end, part.nocase = seen["startswith"], seen["endswith"], seen["nocase"]
			}
		default:
			return r, fmt.Errorf("unsupported keyword %.40s", k)
		}
		if err != nil {
			return r, fmt.Errorf("%s: %w", k, err)
		}
	}
	if r.SID == 0 || r.Rev == 0 || r.Priority == 0 || len(r.Message) == 0 || len(r.Message) > 256 {
		return r, errors.New("require positive sid, rev, priority and a message up to 256 bytes")
	}
	if (len(r.parts) > 0 || seen["dsize"]) && r.proto != 6 && r.proto != 17 {
		return r, errors.New("payload checks require tcp or udp")
	}
	if f[1] == "pkthdr" && r.event == "" || r.event != "" && (len(r.parts) > 0 || r.size >= 0 || r.established || r.stream || seen["packet-only"]) {
		return r, errors.New("incompatible event constraints")
	}
	if buffer != "" && part == nil || f[1] == "http" && !strings.HasPrefix(buffer, "http.") || f[1] == "dns" && r.event == "" && buffer != "dns.query" {
		return r, errors.New("expected compatible application buffer and content")
	}
	if (r.stream || r.established || r.direction != "" && f[1] != "dns") && r.proto != 6 || r.stream && (seen["packet-only"] || seen["dsize"] || len(r.parts) == 0) {
		return r, errors.New("conflicting or unsupported flow constraints")
	}
	for i := range r.parts {
		c := &r.parts[i]
		if c.re != nil {
			continue
		}
		if len(c.pattern) == 0 || len(c.pattern) > 256 || c.offset+len(c.pattern) > SnapLen || c.depth > 0 && c.depth < len(c.pattern) || (c.start || c.end) && (c.offset != 0 || c.depth != 0) {
			return r, errors.New("invalid content size or conflicting modifiers")
		}
		if c.nocase {
			for j := range c.pattern {
				c.pattern[j] = lower(c.pattern[j])
			}
		}
	}
	return r, nil
}

func options(s string) ([]string, error) {
	var out []string
	quoted, escape := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		if escape {
			escape = false
			continue
		}
		switch s[i] {
		case '\\':
			escape = true
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if quoted || escape || strings.TrimSpace(s[start:]) != "" {
		return nil, errors.New("unterminated quote or missing semicolon")
	}
	return out, nil
}
func unquote(v string, content bool) (string, error) {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", errors.New("expected quoted text")
	}
	v = v[1 : len(v)-1]
	var b strings.Builder
	for len(v) > 0 {
		c := v[0]
		v = v[1:]
		switch {
		case c == '\\':
			if len(v) == 0 || !strings.ContainsRune("\\\";:|", rune(v[0])) {
				return "", errors.New("invalid escape")
			}
			b.WriteByte(v[0])
			v = v[1:]
		case c == '|' && content:
			token, tail, ok := strings.Cut(v, "|")
			raw, err := hex.DecodeString(strings.Join(strings.Fields(token), ""))
			if !ok || err != nil || len(raw) == 0 {
				return "", errors.New("invalid hex content")
			}
			b.Write(raw)
			v = tail
		case c == '"' || c < 32:
			return "", errors.New("unexpected quote or control character")
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// compileExpression accepts only a bounded common subset. Never invoke a
// command, install a native library or fall back to a backtracking engine.
func compileExpression(v string) (*regexp.Regexp, error) {
	invalid := errors.New("unsupported pcre expression or flags")
	if len(v) < 5 || len(v) > 264 || !strings.HasPrefix(v, `"/`) || !strings.HasSuffix(v, `"`) {
		return nil, invalid
	}
	raw := v[2 : len(v)-1]
	end := strings.LastIndexByte(raw, '/')
	if end < 1 {
		return nil, invalid
	}
	pattern, flags := raw[:end], raw[end+1:]
	if len(pattern) > 256 || strings.Contains(pattern, "(?") {
		return nil, invalid
	}
	for i, c := range flags {
		if !strings.ContainsRune("ims", c) || strings.ContainsRune(flags[:i], c) {
			return nil, invalid
		}
	}
	for _, c := range pattern {
		if c < 32 || c >= 127 {
			return nil, invalid
		}
	}
	if flags != "" {
		pattern = "(?" + flags + ")" + pattern
	}
	re, err := boundedregex.Compile(pattern)
	if err != nil {
		return nil, invalid
	}
	return re, nil
}
