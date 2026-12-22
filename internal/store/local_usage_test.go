package store

import (
	"math/big"
	"testing"
)

func TestSiteRemainder(t *testing.T) {
	var s siteTotals
	for i, d := range []string{"Unknown", "a.example", "b.example", "c.example"} {
		v := &siteCount{domain: d, service: "Unknown"}
		v.add("download", big.NewInt(int64(i+1)))
		if i == 3 {
			v.add("upload", new(big.Int).Lsh(big.NewInt(1), 65))
		}
		s.finish(v, 2)
	}
	r := s.result()
	if r.Total != "36893488147419103242" || len(r.Sites) != 4 || r.Sites[0].Domain != "c.example" || r.Sites[2].Domain != "Unknown" || !r.Sites[3].Other || r.Sites[3].Total != "2" {
		t.Fatal(r)
	}
}
