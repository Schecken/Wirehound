package signature

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Local opt-in parser census. Do not print rule text, install rules, contact
// publishers, or treat syntactic acceptance as matching equivalence.
func TestLocalCorpus(t *testing.T) {
	required := os.Getenv("WIREHOUND_REQUIRE_CORPUS") == "yes"
	dir := os.Getenv("WIREHOUND_TEST_CORPUS")
	if dir == "" && required {
		t.Fatal("required reference directory missing")
	}
	if dir == "" {
		t.Skip("optional local reference corpus")
	}
	paths, e := filepath.Glob(filepath.Join(dir, "*.rules"))
	if e != nil || len(paths) == 0 || len(paths) > 256 {
		t.Fatal("expected 1 to 256 local files")
	}
	enabled, accepted := 0, 0
	for _, p := range paths {
		before, matched := enabled, accepted
		info, e := os.Lstat(p)
		if e != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
			t.Fatal("invalid reference input")
		}
		f, e := os.Open(p)
		if e != nil {
			t.Fatal(e)
		}
		scan := bufio.NewScanner(f)
		var continued string
		for scan.Scan() {
			line := strings.TrimSpace(scan.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = continued + line
			if len(line) > MaxBytes {
				t.Fatal("oversized logical rule")
			}
			if strings.HasSuffix(line, "\\") {
				continued = strings.TrimSuffix(line, "\\") + " "
				continue
			}
			continued = ""
			enabled++
			if _, e := Compile([]byte(line), home); e == nil {
				accepted++
			}
		}
		if e := f.Close(); e != nil {
			t.Fatal(e)
		}
		if e := scan.Err(); e != nil {
			t.Fatal(e)
		}
		if continued != "" {
			t.Fatal("unterminated rule")
		}
		lines, parsed := enabled-before, accepted-matched
		t.Logf("%q enabled=%d accepted=%d unsupported=%d", filepath.Base(p), lines, parsed, lines-parsed)
	}
	if enabled == 0 {
		t.Fatal("empty corpus")
	}
	t.Logf("%d files, %d logical rules, %d accepted, %d unsupported", len(paths), enabled, accepted, enabled-accepted)
	if required && accepted != enabled {
		t.Fatal("incomplete parser coverage for required corpus")
	}
}
