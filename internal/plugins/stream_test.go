package plugins

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestStreamingManifest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "library")
	x := bytes.Repeat([]byte("test"), 20001)
	sum := fmt.Sprintf("%x", sha256.Sum256(x))
	buf := make([]byte, 1024)
	if err := os.WriteFile(p, x, 0600); err != nil {
		t.Fatal(err)
	}
	if !matchesFile(p, sum, buf) || matchesFile(p, "", buf) {
		t.Fatal("digest")
	}
	if err := os.Symlink(p, p+".link"); err == nil && matchesFile(p+".link", sum, buf) {
		t.Fatal("accepted symlink")
	}
	for _, n := range []int64{int64(len(x) - 1), 0, MaxPackage + 1} {
		if err := os.Truncate(p, n); err != nil {
			t.Fatal(err)
		}
		if matchesFile(p, sum, buf) {
			t.Fatal(n)
		}
	}
}
