package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfiles(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	t.Setenv("PATH", "")
	for i, name := range []string{"lite", "medium", "heavy"} {
		dir := filepath.Join(root, name)
		s, err := Load(Options{File: "../../profiles/" + name + ".toml", DataDir: dir})
		if err != nil || s.Profile != name || s.Limits.Records != 512<<(2*i) || s.Features()["tshark"] != "missing" {
			t.Fatal(name, s, err)
		}
		if _, err = os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("load created state")
		}
	}
	file := filepath.Join(root, "test.toml")
	for i, data := range []string{"[limits]\nqueue_mib=-1", "[limits]\nqueue_records=0", "[server]\nlisten='0.0.0.0:80'", "[server]\nfoo=1", "[recording]\nenabled=true", "profile='heavy'", "[limits]\nqueue_mib=65", "[limits]\ndecoder_jobs=-1", "[wrong]"} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(Options{File: file, Profile: "lite", DataDir: root}); err == nil {
			t.Errorf("accepted %d: %s", i, data)
		}
	}
	os.WriteFile(file, []byte("[server]\nlisten='127.0.0.1:9999'\nrefresh_seconds=10"), 0600)
	s, err := Load(Options{File: file, Profile: "medium", Listen: "[::1]:0", DataDir: root})
	if err != nil || s.Limits.MiB != 8 || s.Server.Refresh != 10 || s.Server.Listen != "[::1]:0" || s.Origins["server.listen"] != "CLI" {
		t.Fatal(fmt.Sprint(s), err)
	}
}
func TestUnsafeDir(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0500)
	defer os.Chmod(dir, 0700)
	for _, p := range []string{dir, dir + "/sub", "/", "../elsewhere"} {
		if _, err := Load(Options{DataDir: p}); err == nil {
			t.Error(p)
		}
	}
}

func TestEncryptedStorageOptIn(t *testing.T) {
	root := t.TempDir()
	if encryptedVolume(root) {
		t.Skip("requires an unencrypted test filesystem")
	}
	file := filepath.Join(root, "wirehound.toml")
	if err := os.WriteFile(file, []byte("[storage]\nrequire_encryption = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"lite", "medium", "heavy"} {
		dir := filepath.Join(root, profile)
		base := Options{DataDir: dir, Profile: profile}
		s, err := Load(base)
		if err != nil || s.Storage.RequireEncryption {
			t.Fatal("default", profile, err)
		}
		for _, cli := range []bool{true, false} {
			o := base
			o.RequireEncryptedStorage = cli
			if !cli {
				o.File = file
			}
			s, err = Load(o)
			if err == nil || !s.Storage.RequireEncryption || !strings.Contains(err.Error(), "encrypted storage required") {
				t.Fatal(profile, cli, err)
			}
			if _, err = os.Stat(dir); !os.IsNotExist(err) {
				t.Fatal("state created during denied startup")
			}
		}
	}
}
