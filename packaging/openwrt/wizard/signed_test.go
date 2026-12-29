package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWizardPluginFiles(t *testing.T) {
	d := t.TempDir()
	for _, name := range []string{"ndpi", "suricata"} {
		if _, err := readPlugin(d, name); err == nil {
			t.Fatal("missing plugin")
		}
		f := "wirehound-" + name + "-openwrt-arm64.whp"
		path := filepath.Join(d, f)
		if err := os.WriteFile(path, []byte("WHP1\ninvalid"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPlugin(d, name); err == nil {
			t.Fatal("malformed plugin")
		}
		if catalog := os.Getenv("WIREHOUND_SIGNED_FIXTURES"); catalog != "" {
			raw, err := readPlugin(catalog, name)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = readPlugin(d, name); err == nil {
				t.Fatal("stripped signature")
			}
		}
	}
}
