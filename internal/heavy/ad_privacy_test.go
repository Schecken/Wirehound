package heavy

import (
	"os"
	"strings"
	"testing"

	"wirehound/internal/policy"
)

func TestAdPrivacySignatures(t *testing.T) {
	data, err := os.ReadFile("../../contracts/ad-privacy.rules")
	if err != nil {
		t.Fatal(err)
	}
	if err = validate(data); err != nil {
		t.Fatal(err)
	}
	pack, err := policy.Load("../../contracts/ad-privacy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pack.Rules {
		if strings.Count(string(data), "tls.sni; content:\""+r.Value+"\"; nocase; startswith; endswith;") != 1 {
			t.Fatal(r.Value)
		}
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "alert ") || !strings.Contains(line, "$HOME_NET any -> $EXTERNAL_NET any") || !strings.Contains(line, "threshold:type limit, track by_src, count 1, seconds 3600;") {
			t.Fatal(line)
		}
		count++
	}
	if count != len(pack.Rules)+4 {
		t.Fatal(count)
	}
}
