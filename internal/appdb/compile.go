// Package appdb handles inert application labels. It never runs imported patterns.
package appdb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"golang.org/x/net/publicsuffix"
	"io"
	"net/netip"
	"sort"
	"strings"
)

const Source = "https://codeload.github.com/v2fly/domain-list-community/tar.gz/refs/heads/master"
const Limit = 2 << 20

var invalid = errors.New("invalid or incomplete application catalog")

func domain(d string) bool {
	if !domainSyntax(d) {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(d)
	return suffix != d
}

// The bundled catalog was compiled against a particular suffix list. Keep
// its literal names loadable when that list changes in a dependency update.
func domainSyntax(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	for _, s := range strings.Split(d, ".") {
		if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return false
		}
		for _, r := range s {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func skip(name string) bool {
	for _, p := range []string{"category-", "geolocation-", "tld-", "private", "public-tracker", "tracker", "ads", "ip-", "url-", "malware", "domain-", "speedtest-", "cn-"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	switch name {
	case "cn", "geosite", "aws", "aws-cn", "azure", "cloudflare", "cloudflare-cn", "akamai", "fastly", "qcloud", "huaweicloud", "google-registry", "public-dns", "cloudfront", "google-trust-services", "vercel", "heroku", "netlify":
		return true
	}
	return false
}
func service(slug string) string {
	switch slug {
	case "github":
		return "GitHub"
	case "youtube":
		return "YouTube"
	case "apple-music":
		return "Apple Music"
	case "apple-tvplus":
		return "Apple TV"
	case "apple-update":
		return "Apple Software Update"
	case "google-play":
		return "Google Play"
	case "openai":
		return "OpenAI"
	case "whatsapp":
		return "WhatsApp"
	case "tiktok":
		return "TikTok"
	case "playstation":
		return "PlayStation"
	case "xbox":
		return "Xbox Live"
	case "icloud":
		return "iCloud"
	case "disneyplus":
		return "Disney+"
	case "paypal":
		return "PayPal"
	case "linkedin":
		return "LinkedIn"
	case "gitlab":
		return "GitLab"
	}
	parts := strings.Split(slug, "-")
	for i, s := range parts {
		if len(s) > 0 {
			parts[i] = strings.ToUpper(s[:1]) + s[1:]
		}
	}
	return strings.Join(parts, " ")
}

// Compile accepts only literal suffixes from individual provider files. No
// archive entry is extracted. Conflicting suffixes have no winner.
func Compile(raw []byte) ([]byte, error) { return compile(raw, false) }

// AdSuggestions accepts only explicit ad tags on named service lists.
// Full-name, keyword, include and regex directives cannot become suffixes.
func AdSuggestions(raw []byte) ([]byte, error) { return compile(raw, true) }
func ValidDomain(name string) bool             { return domain(name) }

func compile(raw []byte, ads bool) ([]byte, error) {
	if len(raw) > Limit {
		return nil, invalid
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, invalid
	}
	defer z.Close()
	stream := &io.LimitedReader{R: z, N: 12 << 20}
	tr := tar.NewReader(stream)
	owners := map[string]string{}
	for count := 0; ; count++ {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil || count >= 5000 {
			return nil, invalid
		}
		name, ok := strings.CutPrefix(h.Name, "domain-list-community-master/data/")
		if !ok || h.Typeflag != tar.TypeReg || len(name) == 0 || len(name) > 45 || skip(name) || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			continue
		}
		if h.Size > 256<<10 {
			return nil, invalid
		}
		body, e := io.ReadAll(tr)
		if e != nil {
			return nil, invalid
		}
		for _, line := range strings.Split(string(body), "\n") {
			line, _, _ = strings.Cut(line, "#")
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			if ads {
				tagged := false
				for _, flag := range f[1:] {
					if flag == "@ads" {
						tagged = true
					}
				}
				if !tagged {
					continue
				}
			}
			d := strings.TrimPrefix(f[0], "domain:")
			switch d {
			case "windows.net", "googleusercontent.com", "cloudfront.net", "amazonaws.com", "azureedge.net", "fastly.net", "akamaized.net", "cloudflare.net", "akamai.net", "edgekey.net":
				continue
			}
			if !domain(d) {
				continue
			}
			if old, ok := owners[d]; ok && old != name {
				owners[d] = ""
			} else {
				owners[d] = name
			}
			if len(owners) > 40000 {
				return nil, invalid
			}
		}
	}
	if _, err = io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
		return nil, invalid
	}
	if !ads {
		applyServiceLabels(owners)
	}
	rows := []string{}
	for d, n := range owners {
		if n != "" {
			rows = append(rows, d+"\t"+service(n))
		}
	}
	sort.Strings(rows)
	out := []byte(strings.Join(rows, "\n") + "\n")
	if ads {
		if len(rows) < 1 || len(rows) > 2048 || len(out) > 128<<10 {
			return nil, invalid
		}
		return out, nil
	}
	if len(rows) < 10000 || len(out) > Limit {
		return nil, invalid
	}
	return out, nil
}

// Keep the reviewed host label when rebuilding the bundled catalogue or
// importing its source. Never override an explicit or disputed owner.
func applyServiceLabels(owners map[string]string) {
	const host = "disney.images.edge.bamgrid.com"
	if _, listed := owners[host]; !listed && owners["bamgrid.com"] == "bamtech" {
		owners[host] = "disney"
	}
}
