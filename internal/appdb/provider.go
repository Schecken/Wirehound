package appdb

import (
	_ "embed"
	"encoding/binary"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

//go:embed as4.dat
var v4 string

//go:embed as6.dat
var v6 string

//go:embed owners.tsv
var owners string

var labels = func() map[uint32]string {
	out := map[uint32]string{}
	for _, s := range strings.Split(strings.TrimSpace(owners), "\n") {
		n, label, _ := strings.Cut(s, "\t")
		id, _ := strconv.ParseUint(n, 10, 32)
		out[uint32(id)] = "AS" + n
		if label != "" {
			out[uint32(id)] += " · " + label
		}
	}
	return out
}()

func Provider(ip netip.Addr) string {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	ip = ip.Unmap()
	ranges := v4
	if ip.Is6() {
		ranges = v6
	}
	addr := string(ip.AsSlice())
	n := len(addr)
	stride := 2*n + 4
	i := sort.Search(len(ranges)/stride, func(i int) bool { return ranges[i*stride+n:i*stride+2*n] >= addr }) * stride
	if i == len(ranges) || ranges[i:i+n] > addr {
		return ""
	}
	return labels[binary.BigEndian.Uint32([]byte(ranges[i+2*n:i+stride]))]
}
