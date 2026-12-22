package heavy

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func field(file, key string) int {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, key+":") {
			a := strings.Fields(line)
			if len(a) > 1 {
				v, _ := strconv.Atoi(a[1])
				return v
			}
		}
	}
	return 0
}
func routerReady(path string) bool {
	f, e := os.Lstat(path)
	return e == nil && f.Mode().IsRegular() && f.Size() <= 1<<20 && field("/proc/meminfo", "MemAvailable") >= 224*1024
}

type loadGuard struct {
	idle, total uint64
	busy        int
}

func (g *loadGuard) check(avail, rss int, idle, total uint64) bool {
	if avail < 160*1024 || rss > 144*1024 {
		return true
	}
	if g.total != 0 && total > g.total && idle >= g.idle && (idle-g.idle)*100 < (total-g.total)*10 {
		g.busy++
	} else {
		g.busy = 0
	}
	g.idle, g.total = idle, total
	return g.busy >= 3
}
func (g *loadGuard) pressured(pid int) bool {
	data, _ := os.ReadFile("/proc/stat")
	var user, nice, system, idle, wait, irq, soft, steal uint64
	fmt.Sscanf(string(data), "cpu %d %d %d %d %d %d %d %d", &user, &nice, &system, &idle, &wait, &irq, &soft, &steal)
	return g.check(field("/proc/meminfo", "MemAvailable"), field(fmt.Sprintf("/proc/%d/status", pid), "VmRSS"), idle, user+nice+system+idle+wait+irq+soft+steal)
}
