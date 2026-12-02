package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/model"
	"github.com/PrzemekMalkowski/mhp/internal/mongostat"
	"github.com/PrzemekMalkowski/mhp/internal/sym"
	"github.com/PrzemekMalkowski/mhp/internal/tcsample"
	"github.com/PrzemekMalkowski/mhp/internal/web"
)

// Server flavors mhp knows: they decide the tracer, the sub-system rules and the server cross-check.
const (
	flavorMySQL   = "mysql"   // mysqld, mariadbd: Performance Schema / Memory_used
	flavorMongoDB = "mongodb" // mongod, mongos: tcmalloc's own samples, serverStatus
)

// flavorOfName tells the flavor from a program name ("" for another program).
func flavorOfName(name string) string {
	name = filepath.Base(name)
	switch {
	case strings.HasPrefix(name, "mysqld"), strings.HasPrefix(name, "mariadbd"):
		return flavorMySQL
	case name == "mongod" || name == "mongos" || strings.HasPrefix(name, "mongod-") || strings.HasPrefix(name, "mongos-"):
		return flavorMongoDB
	}
	return ""
}

// flavorOf tells what server pid runs, from its executable's name (or its comm, when the link is not readable).
func flavorOf(pid int) string {
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		if f := flavorOfName(strings.TrimSuffix(exe, " (deleted)")); f != "" {
			return f
		}
	}
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return flavorOfName(strings.TrimSpace(string(comm)))
}

// mongoOpts are the flags that apply to a MongoDB target.
type mongoOpts struct {
	uri         string
	sampling    bool // switch tcmalloc sampling on through the server when it is off
	sampleBytes int64
	pfsMode     string
	every       time.Duration
	interval    time.Duration
	fromStart   bool // run: mongod was started with sampling on
}

// mongoSources sets up a mongod target: tcmalloc's samples (the tracer) and serverStatus (the cross-check, which
// also switches sampling on). restore switches sampling off again if mhp switched it on. tracer is nil when
// tcmalloc's sample list cannot be read (then the caller may fall back to eBPF).
func mongoSources(pid int, o mongoOpts, sy *sym.Symbolizer, area func([]string) string, srv *web.Server, info map[string]any) (tracer model.Source, rest []model.Source, restore func()) {
	restore = func() {}
	info["flavor"] = flavorMongoDB
	tg, err := tcsample.Find(pid)
	if err != nil {
		log.Printf("tcmalloc sampling not readable in pid %d: %v", pid, err)
	}
	var mu sync.Mutex
	byMhp := false
	gap := &tcsample.Gap{Subsys: "WiredTiger"}
	if tg != nil {
		r0 := tg.SamplingRate()
		src := &tcsample.Source{T: tg, Sym: sy, Interval: o.interval, Area: area, Gap: gap}
		tracer = src
		info["tracer"], info["drilldown"], info["heap"] = true, true, true
		info["heap_src"] = func() string {
			mu.Lock()
			defer mu.Unlock()
			r := src.Rate()
			if r < 0 {
				r = r0
			}
			s := "tcmalloc's own allocation sampling, read from mongod's memory"
			switch {
			case o.fromStart:
				s += fmt.Sprintf(" (from process start: mongod started with heapProfilingSampleIntervalBytes=%d)", o.sampleBytes)
			case r == 0:
				s += " (sampling is off: heapProfilingSampleIntervalBytes=0)"
			case byMhp:
				s += fmt.Sprintf(" (since attach: mhp set heapProfilingSampleIntervalBytes=%d, and sets it back to 0 when it stops)", r)
			default:
				s += fmt.Sprintf(" (heapProfilingSampleIntervalBytes=%d, on before mhp came: the samples cover what was allocated since it was switched on)", r)
			}
			if wt, other, ok := gap.Now(); ok {
				s += fmt.Sprintf("; not covered by the samples (serverStatus totals minus the samples): %.1f MiB of the WiredTiger cache, %.1f MiB other",
					float64(wt)/(1<<20), float64(other)/(1<<20))
			}
			return s
		}
		if o.fromStart {
			info["from_start"] = true
		}
		log.Printf("reading tcmalloc's samples in pid %d (sampling interval now %d bytes)", pid, r0)
		if tg.Stripped && len(tg.BuildID) > 2 {
			found := false
			for _, d := range append(append([]string{}, sym.ExtraDebugDirs...), "/usr/lib/debug") {
				if _, err := os.Stat(filepath.Join(d, ".build-id", tg.BuildID[:2], tg.BuildID[2:]+".debug")); err == nil {
					found = true
				}
			}
			if !found {
				log.Printf("mongod is stripped (build ID %s) and its debug symbols were not found: functions it does not export show as "+
					"mongod+0x... (WiredTiger's are mostly exported). Install the matching debug package (percona-server-mongodb-dbg for "+
					"Percona's packages; the tarballs are separate builds without one) or give its directory with -debug-dir", tg.BuildID)
			}
		}
		if r0 == 0 && (!o.sampling || o.pfsMode == "off") {
			log.Print("tcmalloc sampling is off in mongod: no allocation stacks until it is switched on " +
				"(db.adminCommand({setParameter: 1, heapProfilingSampleIntervalBytes: 262144}))")
		}
	}
	if o.pfsMode == "off" {
		return tracer, nil, restore
	}
	ms := &mongostat.Source{PID: pid, URI: o.uri, Interval: o.every, Ask: mongostat.Ask(askCredentialsFor("MongoDB")),
		Totals: gap.Update,
		Sampling: func(_ int64, mine bool) {
			mu.Lock()
			byMhp = mine
			mu.Unlock()
		}}
	if o.sampling && tg != nil && !o.fromStart {
		ms.SampleBytes = o.sampleBytes
	}
	info["server_version"] = func() string {
		switch {
		case ms.PSMDBVersion != "":
			return "PSMDB " + ms.PSMDBVersion
		case ms.Version == "":
			return ""
		}
		return "MongoDB " + ms.Version
	}
	return tracer, []model.Source{ms}, ms.Restore
}

// mongoRunArgs adds heapProfilingSampleIntervalBytes to a mongod command line (mhp run), so tcmalloc samples from
// the start; fromStart false when the command sets it already (then whatever it says applies).
func mongoRunArgs(argv []string, sampleBytes int64) ([]string, bool) {
	for _, a := range argv[1:] {
		if strings.Contains(a, "heapProfilingSampleIntervalBytes") {
			return argv, false
		}
	}
	return append(append([]string(nil), argv...), "--setParameter", fmt.Sprintf("heapProfilingSampleIntervalBytes=%d", max(sampleBytes, 10000))), true
}

// waitExec waits (up to 5 s) for a just started child to have exec'ed name, so its executable can be read.
func waitExec(pid int, name string) {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == filepath.Base(name) {
			return
		}
	}
}
