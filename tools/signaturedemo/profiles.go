package main

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
	"wirehound/internal/store"
)

// Replay synthetic, directional one-second observations through the real
// accounting and profile queries. No packet capture or household identifiers.
func previewMinute(ctx context.Context, st *store.Store, dataset string, nets []netip.Prefix, now time.Time) error {
	rng := rand.New(rand.NewPCG(25, 7))
	b := source.Batch{Live: true, Dataset: dataset, Networks: nets, Digest: "interface", Next: source.Position{Line: 1}}
	start := now.UTC().Truncate(time.Second).Add(-time.Minute)
	for second := 0; second < 60; second++ {
		at := start.Add(time.Duration(second) * time.Second)
		add := func(device byte, category, service string, down, up int, meanDown, meanUp int) {
			src, dst := netip.AddrFrom4([4]byte{192, 168, 1, device}), netip.AddrFrom4([4]byte{198, 51, 100, device})
			client, server := uint16(51000+int(device)), uint16(443)
			for dir, size := range []int{up, down} {
				if size == 0 {
					continue
				}
				mean := meanUp
				if dir == 1 {
					src, dst = dst, src
					mean = meanDown
				}
				sport, dport := client, server
				if dir == 1 {
					sport, dport = dport, sport
				}
				id := strconv.Itoa(len(b.Flows) + 1)
				b.Flows = append(b.Flows, model.Flow{Version: 1, Kind: "flow", Dataset: dataset, Scope: "lan", Source: "interface/fixture0", Interface: "fixture0", Epoch: "preview", ID: id, Generation: id, Start: at, End: at.Add(950 * time.Millisecond), Received: now, Src: src, Dst: dst, Protocol: 6, SrcPort: &sport, DstPort: &dport, Counter: "delta", Final: true, Basis: "ip", Bytes: uint64(size), Packets: uint64((size + mean - 1) / mean)})
				b.Labels = append(b.Labels, passive.Labels{Category: category, Service: service})
			}
		}
		// Initial buffer fill followed by chunks of varying size and duration.
		for _, burst := range [][2]int{{0, 6}, {10, 2}, {17, 3}, {25, 2}, {31, 3}, {40, 3}, {49, 2}, {55, 3}} {
			if i := second - burst[0]; i >= 0 && i < burst[1] {
				size := 1600000 + rng.IntN(3300000)
				if i == burst[1]-1 {
					size /= 4
				}
				add(23, "Streaming", "YouTube", size, size/48, 1412, 72)
			}
		}
		// A photo sync, a two-way call and page loads with smaller follow-ups.
		if second > 5 && second < 51 && second != 27 {
			size := 570000 + rng.IntN(430000)
			if second == 18 || second == 28 || second > 47 {
				size /= 3
			}
			add(24, "Storage", "iCloud", size/40, size, 85, 1390)
		}
		if second > 8 {
			add(21, "Meetings", "Teams", 60000+rng.IntN(145000), 42000+rng.IntN(104000), 960, 865)
		}
		for _, load := range []int{2, 5, 14, 29, 34, 45, 54} {
			if age := second - load; age >= 0 && age <= 2 {
				size := (260000 + rng.IntN(1400000)) >> (age * 2)
				add(20, "Browsing", "Web", size, 2000+size/21, 1240, 320)
			}
		}
	}
	_, err := st.Commit(ctx, b)
	return err
}
