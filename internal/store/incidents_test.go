package store

import (
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"math/big"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestPrivacyIncidents(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	cfg.History.Days = 31
	st := openTest(t, cfg)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	day := time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC).Unix()
	b := detailBuild{}
	for _, host := range []string{"a.id5-sync.com", "B.id5-sync.com", "unknown.example"} {
		k := detailKey{"lan", "192.0.2.9", host, "HTTPS", "198.51.100.2"}
		b.add(day, k, "upload", big.NewInt(7))
		b.add(day, k, "download", big.NewInt(3))
		k[3] = "WireGuard"
		b.add(day, k, "upload", big.NewInt(90))
	}
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	body := b[day].pack(w)
	for i := int64(0); i < 121; i++ {
		exec("INSERT INTO dashboard_minute VALUES('lab',?,'291','9')", day+i*60)
		exec("INSERT INTO breakdown VALUES('lab',?,?)", day+i*60, body)
	}
	for _, i := range []int64{1, 6, 7} {
		exec("INSERT INTO history_block VALUES('lab',?,900,?)", day-i*86400, body)
	}
	got, err := st.PrivacyIncidents(t.Context(), "lab", day)
	if err != nil || got.Limited || len(got.Services) != 3 || got.Minutes != 151 {
		t.Fatal(got, err)
	}
	v := got.Services[0]
	if v.Provider != "ID5" || v.Category != "Identity" || len(v.Hosts) != 2 || v.Sent != 121*14 || v.Received != 121*6 || v.First != day || v.End != day+121*60 {
		t.Fatal(v)
	}
	past, err := st.PrivacyIncidents(t.Context(), "lab", day-86400)
	if err != nil || len(past.Services) != 3 || past.Minutes != 45 {
		t.Fatal(past, err)
	}
	other, err := st.PrivacyIncidents(t.Context(), "other", day)
	if err != nil || len(other.Services) != 0 || other.Minutes != 0 {
		t.Fatal(other, err)
	}
}
func TestIncidentBounds(t *testing.T) {
	b := incidentBuilder{index: map[incidentKey]*model.ServiceDay{}}
	r := detailRow{fields: [5][]byte{[]byte("lan"), []byte("192.0.2.1"), []byte("a.id5-sync.com")}, up: 1 << 54}
	b.add(r, 60, 60)
	if !b.Limited || len(b.Services) != 0 {
		t.Fatal("unsafe count admitted")
	}
	r.up = 1
	for i := range 40 {
		r.fields[2] = []byte(fmt.Sprintf("d%d.id5-sync.com", i))
		b.add(r, 60, 60)
	}
	if len(b.Services) != 1 || len(b.Services[0].Hosts) != 32 || !b.Services[0].Capped || b.Services[0].Sent != 40 {
		t.Fatal(b.Services)
	}
}

// A busy seven-day view must retain older observations after scanning more
// than a quarter million newer detail rows. Use only synthetic endpoints.
func TestIncidentBusyWeek(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	cfg.History.Days = 31
	st := openTest(t, cfg)
	day := time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC).Unix()
	b := detailBuild{}
	for i := range 500 {
		k := detailKey{"lan", "192.0.2.5", "Unknown", "HTTPS", fmt.Sprint(i)}
		if i < 16 {
			k[2] = fmt.Sprintf("d%d.eu-%d-id5-sync.com", i%8, 3+i/8)
		}
		b.add(day, k, "upload", big.NewInt(1))
	}
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	body := b[day].pack(w)
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	for i := int64(0); i < 550; i++ {
		if _, err = tx.Exec("INSERT INTO history_block VALUES('lab',?,900,?)", day-i*900, body); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	st.incidents.Lock()
	_, err = st.PrivacyIncidents(ctx, "lab", day)
	st.incidents.Unlock()
	if err != context.Canceled {
		t.Fatal(err)
	}
	st.incidents.Lock()
	time.AfterFunc(50*time.Millisecond, st.incidents.Unlock)
	got, err := st.PrivacyIncidents(t.Context(), "lab", day)
	if err != nil || got.Limited || len(got.Services) != 7 || got.Minutes != 8250 || len(got.Services[0].Hosts) != 16 {
		t.Fatal(got, err)
	}
}
