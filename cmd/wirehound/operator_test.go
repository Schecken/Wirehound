package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestOperator(t *testing.T) {
	d := t.TempDir()
	run := func(input, cmd string, args ...string) error {
		return operator(cmd, args, strings.NewReader(input), io.Discard)
	}
	path := d + "/lan"
	if run("em0\n192.0.2.0/24\nno\n", "setup", path) == nil || run("em0\n192.0.2.0/24\nyes\n", "setup", path) != nil || run("em1\n192.0.2.0/24\nyes\n", "setup", path) == nil {
		t.Fatal("unsafe setup")
	}
	keys := d + "/keys"
	if e := run("", "keygen", keys); e != nil {
		t.Fatal(e)
	}
	if e := run("", "sign", keys+"/private", path, path+".sig"); e != nil {
		t.Fatal(e)
	}
	verify := func() error { return run("", "verify", keys+"/public", path, path+".sig") }
	if e := verify(); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if verify() == nil {
		t.Fatal("accepted changed file")
	}
}
