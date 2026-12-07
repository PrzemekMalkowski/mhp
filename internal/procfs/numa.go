package procfs

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// NUMA readings. Every tick: each node's meminfo and numastat, /proc/vmstat's NUMA counters and the process's
// cgroup per-node usage: small files, cheap at any size. Every numaThreadsEvery: the threads' numa_pages_migrated
// (one sched file per thread). With smaps: numa_maps, which walks every resident page like smaps does.

const numaThreadsEvery = 10 * time.Second

type numaState struct {
	sysRoot string // "/sys" (overridable for tests)
	prevT   time.Time
	prevN   map[int][5]int64 // per node: numa_hit, numa_miss, numa_foreign, local_node, other_node (pages)
	prevV   map[string]int64 // vmstat counters
	prevCg  int64            // cgroup numa_pages_migrated (-1: none)
	cgT     time.Time

	thrT    time.Time
	thrMig  int64 // sum of the threads' numa_pages_migrated at thrT
	migRate float64
	pref    int
	exited  int64 // numa_pages_migrated of threads that exited since (kept so the sum does not fall)
	thrLast map[int]int64

	proc        map[int]int64
	procRegions map[string]map[int]int64
	procT       int64
}

var pageSize = int64(os.Getpagesize())

func (s *Source) sys() string {
	if s.numa.sysRoot != "" {
		return s.numa.sysRoot
	}
	return "/sys"
}

// NUMANodes lists the online NUMA nodes (nil when the kernel has no NUMA support).
func NUMANodes() []int { return onlineNodes("/sys") }

func onlineNodes(sys string) []int {
	b, err := os.ReadFile(filepath.Join(sys, "devices/system/node/online"))
	if err != nil {
		return nil
	}
	return parseList(strings.TrimSpace(string(b)))
}

// parseList parses a kernel CPU / node list: "0-3,8,10-11".
func parseList(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		lo, hi, rng := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if rng {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		for i := a; i <= b; i++ {
			out = append(out, i)
		}
	}
	return out
}

// CPUNodes maps CPU numbers to their NUMA node, from the nodes' cpulist ("cpus" of NUMAStats).
func CPUNodes(nodes []model.NUMANode) map[int]int {
	m := map[int]int{}
	for _, n := range nodes {
		for _, c := range parseList(n.CPUs) {
			m[c] = n.ID
		}
	}
	return m
}

func (s *Source) readNUMA(now time.Time) *model.NUMAStats {
	st := &s.numa
	sys := s.sys()
	out := &model.NUMAStats{T: now.UnixMilli(), Balancing: -1, Preferred: -1}
	if b, err := os.ReadFile(filepath.Join(s.root, "sys/kernel/numa_balancing")); err == nil {
		out.Balancing, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	dt := now.Sub(st.prevT).Seconds()
	first := st.prevT.IsZero() || dt <= 0
	rate := func(cur, prev int64) float64 {
		if first || cur < prev {
			return 0
		}
		return float64((cur-prev)*pageSize) / dt
	}
	cur := map[int][5]int64{}
	for _, id := range onlineNodes(sys) {
		dir := filepath.Join(sys, "devices/system/node", "node"+strconv.Itoa(id))
		n := model.NUMANode{ID: id}
		if b, err := os.ReadFile(filepath.Join(dir, "cpulist")); err == nil {
			n.CPUs = strings.TrimSpace(string(b))
		}
		if b, err := os.ReadFile(filepath.Join(dir, "distance")); err == nil {
			for _, f := range strings.Fields(string(b)) {
				d, _ := strconv.Atoi(f)
				n.Distance = append(n.Distance, d)
			}
		}
		if f, err := os.Open(filepath.Join(dir, "meminfo")); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				// "Node 0 MemTotal:       16371156 kB"
				fl := strings.Fields(sc.Text())
				if len(fl) < 4 {
					continue
				}
				v, _ := strconv.ParseInt(fl[3], 10, 64)
				switch fl[2] {
				case "MemTotal:":
					n.Total = v * 1024
				case "MemFree:":
					n.Free = v * 1024
				case "AnonPages:":
					n.Anon = v * 1024
				case "FilePages:":
					n.File = v * 1024
				}
			}
			f.Close()
		}
		var c [5]int64
		if b, err := os.ReadFile(filepath.Join(dir, "numastat")); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				k, v, _ := strings.Cut(l, " ")
				x, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
				switch k {
				case "numa_hit":
					c[0] = x
				case "numa_miss":
					c[1] = x
				case "numa_foreign":
					c[2] = x
				case "local_node":
					c[3] = x
				case "other_node":
					c[4] = x
				}
			}
		}
		cur[id] = c
		p := st.prevN[id]
		n.Hit, n.Miss, n.Foreign, n.Local, n.Other = rate(c[0], p[0]), rate(c[1], p[1]), rate(c[2], p[2]), rate(c[3], p[3]), rate(c[4], p[4])
		out.Nodes = append(out.Nodes, n)
	}
	vm := readVMStat(filepath.Join(s.root, "vmstat"))
	pv := st.prevV
	out.Sys = model.NUMARates{
		Migrated:  rate(vm["numa_pages_migrated"], pv["numa_pages_migrated"]),
		MigrateOK: rate(vm["pgmigrate_success"], pv["pgmigrate_success"]), MigrateFail: rate(vm["pgmigrate_fail"], pv["pgmigrate_fail"]),
		Promoted: rate(vm["pgpromote_success"], pv["pgpromote_success"]),
		Demoted:  rate(vm["pgdemote_kswapd"]+vm["pgdemote_direct"]+vm["pgdemote_khugepaged"], pv["pgdemote_kswapd"]+pv["pgdemote_direct"]+pv["pgdemote_khugepaged"]),
	}
	if !first {
		out.Sys.HintFaults = float64(max(0, vm["numa_hint_faults"]-pv["numa_hint_faults"])) / dt
		out.Sys.HintLocal = float64(max(0, vm["numa_hint_faults_local"]-pv["numa_hint_faults_local"])) / dt
	}
	s.readCgroupNUMA(out, now)
	s.readThreadsNUMA(now)
	out.ProcMigrated, out.Preferred = st.migRate, st.pref
	out.Proc, out.ProcRegions, out.ProcT = st.proc, st.procRegions, st.procT
	st.prevT, st.prevN, st.prevV = now, cur, vm
	return out
}

func readVMStat(path string) map[string]int64 {
	m := map[string]int64{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, " ")
		if ok && (strings.HasPrefix(k, "numa_") || strings.HasPrefix(k, "pgmigrate_") || strings.HasPrefix(k, "pgpromote_") || strings.HasPrefix(k, "pgdemote_")) {
			m[k], _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return m
}

// readCgroupNUMA reads the process's cgroup (v2): per-node anon + file (memory.numa_stat) and the NUMA balancing
// migrations charged to it (memory.stat numa_pages_migrated, kernels that have it).
func (s *Source) readCgroupNUMA(out *model.NUMAStats, now time.Time) {
	st := &s.numa
	b, err := os.ReadFile(filepath.Join(s.dir(), "cgroup"))
	if err != nil {
		return
	}
	var group string
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "0::"); ok {
			group = filepath.Clean("/" + rest)
		}
	}
	if group == "" || group == "/" {
		return // the root cgroup has no numa_stat: that would be the whole machine anyway
	}
	dir := filepath.Join(s.sys(), "fs/cgroup", group)
	ns, err := os.ReadFile(filepath.Join(dir, "memory.numa_stat"))
	if err != nil {
		return
	}
	out.Cgroup = group
	out.CgroupNodes = map[int]int64{}
	for _, l := range strings.Split(string(ns), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || (f[0] != "anon" && f[0] != "file") {
			continue
		}
		for _, kv := range f[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || len(k) < 2 || k[0] != 'N' {
				continue
			}
			id, err1 := strconv.Atoi(k[1:])
			n, err2 := strconv.ParseInt(v, 10, 64)
			if err1 == nil && err2 == nil {
				out.CgroupNodes[id] += n
			}
		}
	}
	mig := int64(-1)
	if ms, err := os.ReadFile(filepath.Join(dir, "memory.stat")); err == nil {
		for _, l := range strings.Split(string(ms), "\n") {
			if v, ok := strings.CutPrefix(l, "numa_pages_migrated "); ok {
				mig, _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	if mig >= 0 && st.prevCg >= 0 && !st.cgT.IsZero() && mig >= st.prevCg {
		if dt := now.Sub(st.cgT).Seconds(); dt > 0 {
			out.CgroupMigrated = float64((mig-st.prevCg)*pageSize) / dt
		}
	}
	st.prevCg, st.cgT = mig, now
}

// readThreadsNUMA sums the threads' numa_pages_migrated (sched files; kernels built with CONFIG_SCHED_DEBUG) every
// numaThreadsEvery, and reads the main thread's preferred node. Threads that exit keep counting in the sum.
func (s *Source) readThreadsNUMA(now time.Time) {
	st := &s.numa
	if !st.thrT.IsZero() && now.Sub(st.thrT) < numaThreadsEvery {
		return
	}
	ents, err := os.ReadDir(filepath.Join(s.dir(), "task"))
	if err != nil {
		return
	}
	cur := make(map[int]int64, len(ents))
	var sum int64
	found := false
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		mig, pref, ok := readSchedNUMA(filepath.Join(s.dir(), "task", e.Name(), "sched"))
		if !ok {
			continue
		}
		found = true
		cur[tid] = mig
		sum += mig
		if tid == s.PID {
			st.pref = pref
		}
	}
	if !found {
		st.thrT = now
		return
	}
	for tid, mig := range st.thrLast {
		if _, ok := cur[tid]; !ok {
			st.exited += mig
		}
	}
	sum += st.exited
	if !st.thrT.IsZero() && sum >= st.thrMig {
		st.migRate = float64((sum-st.thrMig)*pageSize) / now.Sub(st.thrT).Seconds()
	}
	st.thrT, st.thrMig, st.thrLast = now, sum, cur
}

func readSchedNUMA(path string) (mig int64, pref int, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, -1, false
	}
	pref = -1
	for _, l := range strings.Split(string(b), "\n") {
		k, v, found := strings.Cut(l, ":")
		if !found {
			continue
		}
		switch strings.TrimSpace(k) {
		case "numa_pages_migrated":
			mig, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			ok = true
		case "numa_preferred_nid":
			pref, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return mig, pref, ok
}

// readNUMAMaps sums numa_maps' per-node page counts (N0=.. N1=..) in all and by region class (RegionClass).
func (s *Source) readNUMAMaps() {
	f, err := os.Open(filepath.Join(s.dir(), "numa_maps"))
	if err != nil {
		return
	}
	defer f.Close()
	proc, regions := map[int]int64{}, map[string]map[int]int64{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		parseNUMAMapsLine(sc.Text(), proc, regions)
	}
	if sc.Err() != nil {
		return
	}
	st := &s.numa
	st.proc, st.procRegions, st.procT = proc, regions, time.Now().UnixMilli()
}

// parseNUMAMapsLine adds one numa_maps line: "7f..000 default file=/usr/lib/x.so mapped=2 N0=2 kernelpagesize_kB=4",
// "55..000 default heap anon=33 dirty=33 N0=20 N1=13 kernelpagesize_kB=4". numa_maps does not say whether a file
// mapping is private, so the region class of a file is "file: data" unless it is in a library or executable
// directory (code & libs) or deleted.
func parseNUMAMapsLine(line string, proc map[int]int64, regions map[string]map[int]int64) {
	f := strings.Fields(line)
	if len(f) < 3 {
		return
	}
	path, deleted := "", false
	pages := map[int]int64{}
	psize := int64(4)
	for _, kv := range f[2:] {
		switch {
		case kv == "heap":
			path = "[heap]"
		case kv == "stack" || strings.HasPrefix(kv, "stack:"):
			path = "[stack]"
		case strings.HasPrefix(kv, "file="):
			// numa_maps escapes spaces in paths: " (deleted)" comes as "\040(deleted)"
			path, deleted = strings.CutSuffix(kv[len("file="):], `\040(deleted)`)
		case strings.HasPrefix(kv, "kernelpagesize_kB="):
			psize, _ = strconv.ParseInt(kv[len("kernelpagesize_kB="):], 10, 64)
		case len(kv) > 2 && kv[0] == 'N' && kv[1] >= '0' && kv[1] <= '9':
			k, v, ok := strings.Cut(kv[1:], "=")
			if !ok {
				continue
			}
			id, err1 := strconv.Atoi(k)
			n, err2 := strconv.ParseInt(v, 10, 64)
			if err1 == nil && err2 == nil {
				pages[id] += n
			}
		}
	}
	if len(pages) == 0 {
		return
	}
	perms := "rw-s"
	if strings.HasPrefix(path, "/") && (strings.Contains(path, "/lib") || strings.Contains(path, "/bin/") || strings.Contains(path, "/sbin/")) {
		perms = "r-xp"
	}
	class := RegionClass(path, perms, deleted)
	r := regions[class]
	if r == nil {
		r = map[int]int64{}
		regions[class] = r
	}
	for id, n := range pages {
		b := n * psize * 1024
		proc[id] += b
		r[id] += b
	}
}
