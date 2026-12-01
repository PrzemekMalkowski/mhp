package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/heapscan"
	"github.com/PrzemekMalkowski/mhp/internal/shim"
	"github.com/PrzemekMalkowski/mhp/internal/sym"
)

// scanBefore walks the target's glibc heap before libmhp is injected (watch -inject -scan-heap), so the views
// start with what the server allocated before attach instead of from zero. Before the injection, not after: a
// block allocated while the walk runs is then missed (as anything allocated before attach was until now) rather
// than counted twice. nil when it does not apply or fails; mhp goes on without it.
func scanBefore(pid int, info map[string]any) *heapscan.Source {
	if st := shim.RingState(pid); st == shim.Preloaded {
		return nil // libmhp traced it from the start, or from where its ring was first read
	}
	if a := otherAllocator(pid); a != "" {
		log.Printf("heap scan skipped: pid %d uses %s (the scan walks glibc malloc's heaps only)", pid, a)
		return nil
	}
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	var names heapscan.Names
	if c := strings.TrimSpace(string(comm)); strings.HasPrefix(c, "mysqld") {
		n, from, err := heapscan.ReadNames(pid, append(append([]string{}, sym.ExtraDebugDirs...), "/usr/lib/debug"))
		if err != nil {
			log.Printf("heap scan: %v; blocks are labelled by instrument number only", err)
		} else {
			names = n
			log.Printf("heap scan: %d Performance Schema memory instrument names read (array found via %s)", len(n), from)
		}
	}
	opt := heapscan.DefaultOptions
	opt.Names = names
	log.Printf("heap scan of pid %d: walking glibc's heaps before attach (nice 19, at most %d MiB/s)...", pid, opt.Rate>>20)
	snap, err := heapscan.Scan(pid, opt)
	if err != nil {
		log.Printf("heap scan failed: %v (going on without it)", err)
		return nil
	}
	st := snap.Stats
	G := func(n int64) string { return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30)) }
	log.Printf("heap scan: %s live before attach in %d blocks: InnoDB headers %s, my_malloc headers %s, no header %s "+
		"(server headers without an instrument: %s); %d heaps, %d mmapped chunks, %d InnoDB page mappings; read %d MiB in %v",
		G(st.Total()), st.Blocks, G(st.ByKind[heapscan.Innodb]+st.ByKind[heapscan.InnodbAlign]+st.ByKind[heapscan.InnodbPages]),
		G(st.ByKind[heapscan.MyMalloc]), G(st.ByKind[heapscan.Plain]), G(st.Key0),
		st.Heaps, st.MmapChunks, st.PageMaps, st.Read>>20, st.Took.Round(time.Millisecond))
	if st.NotWalked >= 1<<20 {
		log.Printf("heap scan: %d MiB of heap not walked", st.NotWalked>>20)
	}
	if st.Truncated {
		log.Printf("heap scan: stopped at %d blocks (the rest of the heap is not counted)", st.Blocks)
	}
	for _, p := range st.Problems {
		log.Printf("heap scan: %s", p)
	}
	var mu sync.Mutex
	left, blocks, pass := st.Total(), st.Blocks, time.Duration(0)
	info["heap_scan"] = func() string {
		mu.Lock()
		defer mu.Unlock()
		s := fmt.Sprintf("%s in %d blocks found at %s (%s labelled by Performance Schema instrument); %s in %d blocks not freed since",
			G(st.Total()), st.Blocks, snap.T.Format("15:04:05"), G(st.Total()-st.ByKind[heapscan.Plain]-st.Key0), G(left), blocks)
		if pass > 0 {
			s += fmt.Sprintf(" (checked every %v, last check took %v)", max(5*time.Second, 100*pass).Round(time.Second), pass.Round(time.Millisecond))
		}
		if st.NotWalked >= 1<<20 {
			s += fmt.Sprintf("; %d MiB of heap not walked", st.NotWalked>>20)
		}
		return s
	}
	return &heapscan.Source{Snap: snap, Names: names, Every: 5 * time.Second, Rate: opt.Rate,
		Info: func(l int64, b int, p time.Duration) {
			mu.Lock()
			left, blocks, pass = l, b, p
			mu.Unlock()
		}}
}

// otherAllocator names a jemalloc or tcmalloc mapped into pid ("" when none).
func otherAllocator(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		base := filepath.Base(f[5])
		if strings.HasPrefix(base, "libjemalloc") || strings.HasPrefix(base, "libtcmalloc") || strings.HasPrefix(base, "libmimalloc") {
			return base
		}
	}
	return ""
}
