package store

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"wirehound/contracts"
	"wirehound/internal/capture"
	"wirehound/internal/model"
	"wirehound/internal/testcapture"
)

func TestPacketJourney(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	path := filepath.Join(t.TempDir(), "synthetic")
	raw := testcapture.Classic(24)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	stats, e := st.OpenCapture(ctx, path, "demo", nets)
	if e != nil || stats.Accepted != 24 {
		t.Fatal(stats, e)
	}
	st.Close()
	st = openTest(t, s)
	defer st.Close()
	q := model.Selection{Filter: model.Filter{Dataset: "demo"}}
	v, e := st.Inspect(ctx, q)
	if e != nil || len(v.Groups) != 3 {
		t.Fatal(v, e)
	}
	q.Device = v.Groups[0].Name
	v, e = st.Inspect(ctx, q)
	if e != nil || len(v.Groups) != 1 {
		t.Fatal(v, e)
	}
	q.Conversation = v.Groups[0].Name
	v, e = st.Inspect(ctx, q)
	if e != nil || len(v.Packets) != 8 {
		t.Fatal(v, e)
	}
	ids := []int{v.Packets[0].Number, v.Packets[2].Number}
	frames, e := st.Frames(ctx, q, ids)
	if e != nil {
		t.Fatal(e)
	}
	out, e := capture.Export(frames)
	if e != nil {
		t.Fatal(e)
	}
	i := 0
	stats, e = capture.Read(ctx, bytes.NewReader(out), func(f capture.Frame) error {
		if !bytes.Equal(f.Data, frames[i].Data) || f.NS != frames[i].NS || f.Original != frames[i].Original {
			t.Fatal("frame mismatch")
		}
		i++
		return nil
	})
	if e != nil || i != 2 {
		t.Fatal(stats, e)
	}
	if _, e = st.Frames(ctx, q, []int{1}); e == nil {
		t.Fatal("cross-device selection")
	}
	raw[frames[0].Offset] ^= 1
	os.WriteFile(path, raw, 0600)
	if _, e = st.Frames(ctx, q, ids); e == nil {
		t.Fatal("changed bytes")
	}
	os.WriteFile(path, out, 0600)
	if a, e := st.OpenCapture(ctx, path, "copy", nets); e != nil || a.Accepted != 2 {
		t.Fatal(a, e)
	}
	if _, e := st.OpenCapture(ctx, path, "demo", nets); e == nil {
		t.Fatal("mixed datasets")
	}
}

func TestRankedTraffic(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	path := filepath.Join(t.TempDir(), "many")
	raw := testcapture.Classic(24)
	offset := 24
	for i := range 24 {
		n := int(binary.LittleEndian.Uint32(raw[offset+8:]))
		ip := raw[offset+16+14:]
		local := 15
		if i%2 == 1 {
			local = 19
		}
		ip[local] = byte(20 + i/2)
		offset += 16 + n
	}
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := st.OpenCapture(t.Context(), path, "many", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); e != nil {
		t.Fatal(e)
	}
	s, e := st.Summary(t.Context(), model.Filter{Dataset: "many"})
	if e != nil || s.Devices != 12 || s.Total != "3456" || len(s.Rankings) != 7 {
		t.Fatal(s, e)
	}
	if r := s.Rankings[0].Rows; len(r) != 11 || r[10].Name != "Other" {
		t.Fatal(r)
	}
	for _, r := range s.Rankings {
		up, down := 0, 0
		for _, g := range r.Rows {
			a, _ := strconv.Atoi(g.Upload)
			b, _ := strconv.Atoi(g.Download)
			up += a
			down += b
		}
		if up != 864 || down != 2592 {
			t.Fatal(r)
		}
	}
}
func TestUpgrade(t *testing.T) {
	s := settings(t)
	s.DataDir = filepath.Join(t.TempDir(), "upgrade")
	if err := os.Mkdir(s.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.DataDir, "wirehound.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(contracts.Migration); err != nil {
		t.Fatal(err)
	}
	db.Close()
	os.Chmod(path, 0600)
	st := openTest(t, s)
	st.Close()
	backups, _ := filepath.Glob(filepath.Join(s.DataDir, "rollback-v1-*.db"))
	if len(backups) != 1 {
		t.Fatal(backups)
	}
	db, err = sql.Open("sqlite", backups[0])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 1 {
		t.Fatal(version, err)
	}
}
