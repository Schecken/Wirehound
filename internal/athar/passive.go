// Package athar evaluates passive HTTP observations only. It has no network
// client. A rule that requires unavailable evidence fails closed.
package athar

import (
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"regexp"
	"strconv"
	"strings"
	"wirehound/internal/boundedregex"
)

type Fields map[string][]string
type predicate func(Fields) bool
type Rule struct {
	ID, Service, Category, Author, Confidence string
	match                                     predicate
	body                                      bool
}

func (r *Rule) Matches(f Fields) bool { return r.match(f) }

var bad = errors.New("invalid or unsupported passive Athar rule")
var nameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)
var headerRE = regexp.MustCompile(`^http\.headers\.[a-z0-9_-]+$`)
var uuid = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

func check(n *yaml.Node, depth int) bool {
	if depth > 12 || n.Anchor != "" || n.Kind == yaml.AliasNode || len(n.Content) > 256 || len(n.Value) > 4096 {
		return false
	}
	keys := map[string]bool{}
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			if c.Kind != yaml.ScalarNode || keys[c.Value] || c.Value == "<<" {
				return false
			}
			keys[c.Value] = true
		}
		if !check(c, depth+1) {
			return false
		}
	}
	return true
}
func obj(n *yaml.Node) map[string]*yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	m := map[string]*yaml.Node{}
	for i := 0; i < len(n.Content); i += 2 {
		m[n.Content[i].Value] = n.Content[i+1]
	}
	return m
}
func val(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}
func list(n *yaml.Node) []*yaml.Node {
	if n.Kind == yaml.SequenceNode {
		return n.Content
	}
	return []*yaml.Node{n}
}
func combine(ps []predicate, all bool) predicate {
	return func(f Fields) bool {
		for _, p := range ps {
			if p(f) != all {
				return !all
			}
		}
		return all
	}
}
func Compile(raw string) (*Rule, error) {
	if len(raw) > 16384 {
		return nil, bad
	}
	d := yaml.NewDecoder(strings.NewReader(raw))
	var doc yaml.Node
	if d.Decode(&doc) != nil || len(doc.Content) != 1 || d.Decode(new(yaml.Node)) != io.EOF || !check(&doc, 0) {
		return nil, bad
	}
	m := obj(doc.Content[0])
	target, ident := obj(m["target"]), obj(m["identifies"])
	for key := range target {
		switch key {
		case "protocol", "transport", "tls":
		default:
			return nil, bad
		}
	}
	if m["probes"] != nil || m["extract"] != nil || val(target["protocol"]) != "http" || target["transport"] != nil && val(target["transport"]) != "tcp" || target["tls"] != nil && val(target["tls"]) != "none" && val(target["tls"]) != "auto" {
		return nil, bad
	}
	r := &Rule{ID: val(m["id"]), Author: val(m["author"]), Confidence: val(m["confidence"]), Service: val(ident["product"]), Category: val(ident["category"])}
	if r.Service == "" {
		r.Service = val(ident["family"])
	}
	if !uuid.MatchString(r.ID) || val(m["title"]) == "" {
		return nil, bad
	}
	switch val(m["status"]) {
	case "stable", "test", "experimental":
	default:
		return nil, bad
	}
	switch r.Confidence {
	case "low", "medium", "high", "certain":
	default:
		return nil, bad
	}
	for _, s := range []string{r.Service, r.Category, r.Author} {
		if len(s) > 120 || strings.ContainsAny(s, "\r\n\x00") {
			return nil, bad
		}
	}
	if r.Service == "" || r.Author == "" {
		return nil, bad
	}
	selections := map[string]predicate{}
	detection := obj(m["detection"])
	clauses := 0
	for name, node := range detection {
		if name == "condition" {
			continue
		}
		if !nameRE.MatchString(name) || name == "probe" || len(selections) >= 16 {
			return nil, bad
		}
		var alternatives []predicate
		for _, group := range list(node) {
			var terms []predicate
			for k, v := range obj(group) {
				if strings.HasPrefix(k, "http.body") || strings.HasPrefix(k, "http.title") {
					r.body = true
				}
				clauses += len(list(v))
				if clauses > 32 {
					return nil, bad
				}
				p, e := field(k, v)
				if e != nil {
					return nil, e
				}
				terms = append(terms, p)
			}
			if len(terms) == 0 {
				return nil, bad
			}
			alternatives = append(alternatives, combine(terms, true))
		}
		if len(alternatives) == 0 {
			return nil, bad
		}
		selections[name] = combine(alternatives, false)
	}
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(val(detection["condition"])))
	if len(tokens) > 64 || len(tokens) == 0 {
		return nil, bad
	}
	parser := expression{tokens, selections}
	p, err := parser.parse(0)
	if err != nil || len(parser.tokens) != 0 {
		return nil, bad
	}
	r.match = p
	if tests := m["tests"]; tests != nil {
		if tests.Kind != yaml.SequenceNode {
			return nil, bad
		}
		for i, test := range tests.Content {
			tc := obj(test)
			f := Fields{}
			for k, v := range obj(tc["response"]) {
				for _, item := range list(v) {
					if item.Kind != yaml.ScalarNode {
						return nil, bad
					}
					f[k] = append(f[k], item.Value)
				}
			}
			want := val(tc["expect"])
			if want != "match" && want != "no_match" || r.match(f) != (want == "match") {
				return nil, fmt.Errorf("Athar fixture %d failed", i+1)
			}
		}
	}
	return r, nil
}

type expression struct {
	tokens     []string
	selections map[string]predicate
}

func (e *expression) pop() string {
	if len(e.tokens) == 0 {
		return ""
	}
	s := e.tokens[0]
	e.tokens = e.tokens[1:]
	return s
}
func (e *expression) parse(min int) (predicate, error) {
	name := e.pop()
	var left predicate
	switch name {
	case "(":
		p, err := e.parse(0)
		if err != nil || e.pop() != ")" {
			return nil, bad
		}
		left = p
	case "not":
		p, err := e.parse(3)
		if err != nil {
			return nil, bad
		}
		left = func(f Fields) bool { return !p(f) }
	case "1", "all":
		if e.pop() != "of" {
			return nil, bad
		}
		pattern := e.pop()
		var matches []predicate
		for k, p := range e.selections {
			if pattern == "them" || strings.HasSuffix(pattern, "*") && strings.HasPrefix(k, strings.TrimSuffix(pattern, "*")) {
				matches = append(matches, p)
			}
		}
		if len(matches) == 0 {
			return nil, bad
		}
		left = combine(matches, name == "all")
	default:
		left = e.selections[name]
		if left == nil {
			return nil, bad
		}
	}
	for len(e.tokens) > 0 {
		op := e.tokens[0]
		prec := map[string]int{"and": 2, "or": 1}[op]
		if prec == 0 || prec < min {
			break
		}
		e.pop()
		right, err := e.parse(prec + 1)
		if err != nil {
			return nil, err
		}
		left = combine([]predicate{left, right}, op == "and")
	}
	return left, nil
}
func field(key string, node *yaml.Node) (predicate, error) {
	split := strings.Split(key, "|")
	k := split[0]
	if !headerRE.MatchString(k) && k != "http.title" && k != "http.body" && k != "http.status_code" && k != "http.headers_raw" && k != "http.body.sha256" {
		return nil, bad
	}
	mode := ""
	all, cased := false, false
	for _, m := range split[1:] {
		switch m {
		case "all":
			all = true
		case "cased":
			cased = true
		case "contains", "startswith", "endswith", "re", "exists", "gt", "gte", "lt", "lte":
			if mode != "" {
				return nil, bad
			}
			mode = m
		default:
			return nil, bad
		}
	}
	if mode == "exists" {
		v := val(node)
		if v != "true" && v != "false" {
			return nil, bad
		}
		return func(f Fields) bool { return (len(f[k]) > 0) == (v == "true") }, nil
	}
	var ps []predicate
	for _, v := range list(node) {
		literal := val(v)
		if literal == "" || len(literal) > 256 {
			return nil, bad
		}
		if mode == "gt" || mode == "gte" || mode == "lt" || mode == "lte" {
			limit, err := strconv.Atoi(literal)
			if err != nil || k != "http.status_code" {
				return nil, bad
			}
			ps = append(ps, func(f Fields) bool {
				for _, a := range f[k] {
					n, e := strconv.Atoi(a)
					if e == nil && (mode == "gt" && n > limit || mode == "gte" && n >= limit || mode == "lt" && n < limit || mode == "lte" && n <= limit) {
						return true
					}
				}
				return false
			})
			continue
		}
		pattern := literal
		if mode != "re" {
			var b strings.Builder
			if !cased {
				b.WriteString("(?i)")
			}
			b.WriteString("(?s)")
			if mode != "contains" && mode != "endswith" {
				b.WriteString("^")
			}
			escape := false
			for _, c := range literal {
				if escape {
					if c != '*' && c != '?' && c != '\\' {
						return nil, bad
					}
					b.WriteString(regexp.QuoteMeta(string(c)))
					escape = false
					continue
				}
				switch c {
				case '\\':
					escape = true
				case '*':
					b.WriteString(".*")
				case '?':
					b.WriteString(".")
				default:
					b.WriteString(regexp.QuoteMeta(string(c)))
				}
			}
			if escape {
				return nil, bad
			}
			if mode != "contains" && mode != "startswith" {
				b.WriteString("$")
			}
			pattern = b.String()
		}
		re, err := boundedregex.Compile(pattern)
		if err != nil {
			return nil, bad
		}
		ps = append(ps, func(f Fields) bool {
			for _, value := range f[k] {
				if re.MatchString(value) {
					return true
				}
			}
			return false
		})
	}
	if len(ps) == 0 {
		return nil, bad
	}
	return combine(ps, all), nil
}
