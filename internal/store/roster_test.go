package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestRoster(t *testing.T) {
	var r roster
	now := time.Now()
	for _, ip := range []string{"10.0.0.10", "10.0.0.2"} {
		r.remember("live", map[rosterID]model.LocalHost{{"lan", ip}: {Address: ip, Scope: "lan", LastSeen: now}})
	}
	for _, age := range []time.Duration{10 * time.Minute, 24 * time.Hour} {
		var out model.LocalSnapshot
		r.merge("live", now.Add(age), 0, &out, func(string) bool { return true })
		if age < 24*time.Hour && (len(out.Hosts) != 2 || out.Hosts[0].Address != "10.0.0.2") || age == 24*time.Hour && len(out.Hosts) != 0 {
			t.Fatal(out)
		}
	}
}

func TestRosterObservedName(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	host := model.LocalHost{Scope: "lan", Address: "192.0.2.5", MAC: "02:00:00:00:00:05", Name: "printer.local", LastSeen: start}
	remember := func(r *roster, h model.LocalHost) {
		r.remember("live", map[rosterID]model.LocalHost{{h.Scope, h.Address}: h})
	}
	merge := func(r *roster, dataset string, h model.LocalHost) model.LocalHost {
		t.Helper()
		out := model.LocalSnapshot{Hosts: []model.LocalHost{h}}
		r.merge(dataset, h.LastSeen, 0, &out, func(string) bool { return true })
		for _, got := range out.Hosts {
			if got.Scope == h.Scope && got.Address == h.Address {
				return got
			}
		}
		t.Fatal("missing host")
		return model.LocalHost{}
	}
	t.Run("unnamed minutes do not renew the name", func(t *testing.T) {
		var r roster
		remember(&r, host)
		row := host
		row.Name = ""
		for _, minute := range []int{1, 2, 9, 10, 11} {
			row.LastSeen = start.Add(time.Duration(minute) * time.Minute)
			remember(&r, row)
			want := host.Name
			if minute >= 10 {
				want = ""
			}
			if got := merge(&r, "live", row); got.Name != want {
				t.Fatalf("minute %d: got %q, want %q", minute, got.Name, want)
			}
		}
	})
	t.Run("new name wins", func(t *testing.T) {
		var r roster
		remember(&r, host)
		row := host
		row.Name = "office.local"
		row.LastSeen = start.Add(9 * time.Minute)
		remember(&r, row)
		remember(&r, host) // Out-of-order observation.
		row.Name = ""
		row.LastSeen = start.Add(11 * time.Minute)
		if got := merge(&r, "live", row); got.Name != "office.local" {
			t.Fatalf("got %q", got.Name)
		}
	})
	t.Run("shared hardware cannot identify a guest", func(t *testing.T) {
		var r roster
		remember(&r, host)
		row := host
		row.Name = ""
		row.LastSeen = start.Add(time.Minute)
		guest := row
		guest.Address = "192.0.2.7"
		remember(&r, guest)
		remember(&r, row)
		if got := merge(&r, "live", row); got.Name != "" {
			t.Fatalf("shared MAC supplied %q", got.Name)
		}
		guest.MAC = ""
		guest.LastSeen = start.Add(2 * time.Minute)
		remember(&r, guest)
		row.LastSeen = guest.LastSeen
		if got := merge(&r, "live", row); got.Name != "" {
			t.Fatalf("recently shared MAC supplied %q", got.Name)
		}
	})
	t.Run("changed hardware invalidates a name", func(t *testing.T) {
		var r roster
		remember(&r, host)
		row := host
		row.Name, row.MAC = "", "02:00:00:00:00:06"
		row.LastSeen = start.Add(time.Minute)
		remember(&r, row)
		row.MAC = host.MAC
		row.LastSeen = start.Add(2 * time.Minute)
		if got := merge(&r, "live", row); got.Name != "" {
			t.Fatalf("revived %q after address reuse", got.Name)
		}
	})
	t.Run("only unicast hardware can carry a name", func(t *testing.T) {
		for _, mac := range []string{"", "00:00:00:00:00:00", "01:00:5e:01:02:03", "invalid"} {
			var r roster
			row := host
			row.MAC = mac
			remember(&r, row)
			row.Name = ""
			row.LastSeen = start.Add(time.Minute)
			if got := merge(&r, "live", row); got.Name != "" {
				t.Errorf("MAC %q supplied %q", mac, got.Name)
			}
		}
	})
	t.Run("hardware hints do not imply a name or renew themselves", func(t *testing.T) {
		var r roster
		remember(&r, host)
		row := host
		row.Name, row.MAC = "", ""
		for _, minute := range []int{1, 9, 10} {
			row.LastSeen = start.Add(time.Duration(minute) * time.Minute)
			remember(&r, row)
			want := host.MAC
			if minute == 10 {
				want = ""
			}
			if got := merge(&r, "live", row); got.Name != "" || got.MAC != want {
				t.Fatalf("minute %d: got %q, %q", minute, got.Name, got.MAC)
			}
		}
	})
	for _, tc := range []struct{ dataset, scope, ip, mac string }{
		{"live", "lan", host.Address, "02:00:00:00:00:06"},
		{"live", "lan", host.Address, ""},
		{"live", "lan", "192.0.2.6", host.MAC},
		{"live", "guest", host.Address, host.MAC},
		{"import", "lan", host.Address, host.MAC},
	} {
		var r roster
		remember(&r, host)
		row := model.LocalHost{Scope: tc.scope, Address: tc.ip, MAC: tc.mac, LastSeen: start.Add(time.Minute)}
		if got := merge(&r, tc.dataset, row); got.Name != "" {
			t.Errorf("%+v inherited %q", tc, got.Name)
		}
	}
}
