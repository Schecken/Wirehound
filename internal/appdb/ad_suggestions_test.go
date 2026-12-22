package appdb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestAdSuggestions(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, slug := range []string{"example", "category-httpdns-cn"} {
		s := "domain:ads." + slug + ".org @ads\nignore.example.org\nfull:exact.example.org @ads\ncloudfront.net @ads\n"
		if e := tw.WriteHeader(&tar.Header{Name: "domain-list-community-master/data/" + slug, Size: int64(len(s))}); e != nil {
			t.Fatal(e)
		}
		tw.Write([]byte(s))
	}
	tw.Close()
	gz.Close()
	b, e := AdSuggestions(buf.Bytes())
	if e != nil || !strings.HasPrefix(string(b), "ads.example.org\t") || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatal(string(b), e)
	}
	if _, e = AdSuggestions([]byte("invalid")); e == nil {
		t.Fatal("bad archive")
	}
}
