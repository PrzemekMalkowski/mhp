// Package model holds the data types shared by sources, the aggregator and the UI.
package model

import (
	"context"
	"time"
)

// ProcStats is process-level memory accounting, normally from /proc.
type ProcStats struct {
	RSS         int64  `json:"rss"`
	Anon        int64  `json:"anon"`
	File        int64  `json:"file"`
	Shmem       int64  `json:"shmem"`
	Swap        int64  `json:"swap"`
	THP         int64  `json:"thp"`
	CgroupLimit int64  `json:"cgroup_limit"` // 0 = unlimited/unknown
	Threads     int    `json:"threads"`
	MinFlt      uint64 `json:"minflt"`
	MajFlt      uint64 `json:"majflt"`
	// glibc arena mappings from the last smaps read (0 when smaps is off or no arena mapping was found):
	// read-write size, resident part, non-main heaps found, read time (unix ms)
	ArenaMapped int64 `json:"arena_mapped,omitempty"`
	ArenaRSS    int64 `json:"arena_rss,omitempty"`
	ArenaHeaps  int   `json:"arena_heaps,omitempty"`
	ArenaT      int64 `json:"arena_t,omitempty"`
}

// AllocDelta is a change of live bytes attributed to one (stack, allocating thread).
// Stack is root-first. Alloc/Free are gross (weighted) bytes since the previous delta.
// Thread is an optional role override; normally the aggregator names TID from ThreadStats.
type AllocDelta struct {
	Kind   Kind     `json:"kind,omitempty"`
	Stack  []string `json:"stack"`
	TID    int      `json:"tid"`
	Thread string   `json:"thread,omitempty"`
	Alloc  int64    `json:"alloc"`
	Free   int64    `json:"free"`
	N      int64    `json:"n,omitempty"`   // samples (heap) or pages (faults) behind Alloc
	Max    int64    `json:"max,omitempty"` // largest single request among the samples, bytes
}

// Kind separates what a delta measures. Live heap deltas have allocs and frees; fault deltas
// only accumulate (bytes of pages first touched), since the kernel reclaims pages lazily.
type Kind uint8

const (
	KindHeap  Kind = 0 // sampled malloc/mmap (libmhp, eBPF)
	KindFault Kind = 1 // page faults (perf)
	// KindBefore: live memory allocated before mhp attached, found by the heap scan (watch -inject). It counts as
	// live heap (totals, sub-systems, threads, flame graphs) but was not allocated in any time range: frees only.
	KindBefore Kind = 2
)

// ThreadStat is a per-thread /proc/<pid>/task/<tid>/stat sample (cumulative counters).
// Linux has no per-thread RSS: the address space is shared. Faults and CPU are per thread.
type ThreadStat struct {
	TID    int    `json:"tid"`
	Comm   string `json:"comm"`
	MinFlt uint64 `json:"minflt"`
	MajFlt uint64 `json:"majflt"`
	CPU    uint64 `json:"cpu"` // utime+stime, clock ticks
	// Processor is the CPU the thread last ran on (stat field 39): with NUMA, the node it runs on
	Processor int `json:"processor"`
}

// TracerStats is self-monitoring of an allocation tracer.
type TracerStats struct {
	Name       string `json:"name"`
	Sampled    uint64 `json:"sampled"`
	Drops      uint64 `json:"drops"`       // events lost (ring full)
	TableDrops uint64 `json:"table_drops"` // sampled allocations not tracked
	Backlog    uint64 `json:"backlog"`     // unread events
	SampleRate uint64 `json:"sample_bytes"`
	LivePtrs   int    `json:"live_ptrs"`
}

// Tick is what a Source emits. Any part may be empty: the aggregator merges
// whatever it gets, so a procfs source and an eBPF source can feed it together.
type Tick struct {
	T       time.Time        `json:"t"`
	Proc    *ProcStats       `json:"proc,omitempty"`
	Regions map[string]int64 `json:"regions,omitempty"` // RSS by mapping class
	// RegionSwap is swapped-out bytes by mapping class, read with Regions; nil when nothing is swapped out.
	RegionSwap map[string]int64 `json:"region_swap,omitempty"`
	Allocs     []AllocDelta     `json:"allocs,omitempty"`
	Threads    []ThreadStat     `json:"threads,omitempty"`
	Tracer     *TracerStats     `json:"tracer,omitempty"`
	PFS        *PFSStats        `json:"pfs,omitempty"`
	Heap       *HeapStats       `json:"heap,omitempty"`
	// PeakRise is how far the tracer's live total rose above its value at the previous tick, at its highest
	// point in event order: a spike allocated and freed between ticks still shows.
	PeakRise int64            `json:"peak_rise,omitempty"`
	AreaRise map[string]int64 `json:"area_rise,omitempty"` // the same per sub-system (tracers given a classifier)
	Arenas   *ArenaStats      `json:"arenas,omitempty"`
	// Ages: the tracer's live samples by age, per stack (every track.AgeEvery; nil in other ticks). Replaces the
	// previous report of the same tracer.
	Ages []StackAge `json:"ages,omitempty"`
	// NUMA: per-node memory and NUMA counters (procfs source, when NUMA is on)
	NUMA *NUMAStats `json:"numa,omitempty"`
	// Nodes: the NUMA node of the tracer's live samples, per stack (every track.NodeEvery when NUMA is on; nil in
	// other ticks). Replaces the previous report of the same tracer.
	Nodes *NodeReport `json:"nodes,omitempty"`
}

// NUMAStats is the NUMA view of the machine and of the process: memory per node, where allocations landed, and
// page migrations. Rates are per second since the previous reading; page counts are converted to bytes.
type NUMAStats struct {
	T         int64      `json:"t"` // unix ms
	Nodes     []NUMANode `json:"nodes"`
	Balancing int        `json:"balancing"` // kernel.numa_balancing: 0 off, 1 NUMA balancing, 2 memory tiering (-1 unknown)
	Sys       NUMARates  `json:"sys"`       // whole machine (/proc/vmstat)
	// the process: resident bytes per node from numa_maps (read with smaps, so as often), in all and by region
	// class; ProcT is when it was read (0: not yet, or smaps is off)
	Proc        map[int]int64            `json:"proc,omitempty"`
	ProcRegions map[string]map[int]int64 `json:"proc_regions,omitempty"`
	ProcT       int64                    `json:"proc_t,omitempty"`
	// pages NUMA balancing moved for the process's threads (sum of their numa_pages_migrated), bytes/s, and the
	// main thread's preferred node (-1: none)
	ProcMigrated float64 `json:"proc_migrated"`
	Preferred    int     `json:"preferred"`
	// the process's cgroup (v2): bytes per node (memory.numa_stat anon + file) and its migration rate (memory.stat)
	Cgroup         string        `json:"cgroup,omitempty"`
	CgroupNodes    map[int]int64 `json:"cgroup_nodes,omitempty"`
	CgroupMigrated float64       `json:"cgroup_migrated,omitempty"`
}

// NUMANode is one node: its memory (meminfo) and its page allocation counters (numastat) as rates in bytes/s.
// Hit: allocated here as intended; Miss: allocated here although another node was preferred (that one was full);
// Foreign: meant for here but allocated elsewhere; Local / Other: allocated here for a task running on this node /
// on another node.
type NUMANode struct {
	ID       int     `json:"id"`
	CPUs     string  `json:"cpus"`
	Distance []int   `json:"distance,omitempty"`
	Total    int64   `json:"total"`
	Free     int64   `json:"free"`
	Anon     int64   `json:"anon"`
	File     int64   `json:"file"`
	Hit      float64 `json:"hit"`
	Miss     float64 `json:"miss"`
	Foreign  float64 `json:"foreign"`
	Local    float64 `json:"local"`
	Other    float64 `json:"other"`
}

// NUMARates are machine-wide NUMA balancing and migration rates (/proc/vmstat), bytes/s except HintFaults and
// HintLocal (faults/s: NUMA balancing's sampling faults, and those that found the page already local).
type NUMARates struct {
	Migrated    float64 `json:"migrated"`     // numa_pages_migrated: moved by NUMA balancing
	MigrateOK   float64 `json:"migrate_ok"`   // pgmigrate_success: moved for any reason (balancing, compaction, tiering)
	MigrateFail float64 `json:"migrate_fail"` // pgmigrate_fail
	HintFaults  float64 `json:"hint_faults"`
	HintLocal   float64 `json:"hint_local"`
	Promoted    float64 `json:"promoted"` // memory tiering: to a faster node
	Demoted     float64 `json:"demoted"`  // ... to a slower one
}

// NodeReport is where a tracer's live samples are: per stack, bytes by NUMA node, found by asking the kernel
// (move_pages without moving) for the node of a random page of each sampled allocation (and of random pages spread over
// each tracked mapping). Node -1 is memory not resident: never touched, or swapped out.
type NodeReport struct {
	T      int64        `json:"t"` // unix ms
	CostNs int64        `json:"cost_ns"`
	Pages  int          `json:"pages"`  // pages asked about
	Scaled bool         `json:"scaled"` // more samples than the budget: a spread of them stands for all
	Stacks []StackNodes `json:"stacks"`
}

type StackNodes struct {
	Stack []string
	Bytes map[int]int64
}

// AgeBuckets are the upper bounds of the age buckets of StackAge (the last bucket is open).
var AgeBuckets = [...]time.Duration{time.Minute, 10 * time.Minute, time.Hour}

// StackAge is how old a stack's live sampled bytes are: allocated less than 1 min ago, 1-10 min, 10-60 min, longer.
// A leak keeps allocations of every age alive; working memory is mostly young.
type StackAge struct {
	Stack []string
	Bytes [len(AgeBuckets) + 1]int64
}

// ArenaStats is the allocator's per-arena detail. glibc: malloc_info() taken inside the target by libmhp, every
// arena's size and the free memory glibc keeps in it. glibc returns memory to the OS only from the top of an arena
// (and from whole sub-heaps), so free chunks below a live one stay in RSS until malloc_trim, unless their pages were
// never touched. jemalloc: mallctl's per-arena statistics, taken by libmhp (Arena's jemalloc fields; the glibc ones
// stay zero). Google tcmalloc (MongoDB's serverStatus): no arenas, its caches per CPU instead (TC).
type ArenaStats struct {
	T int64 `json:"t"` // unix ms
	// Allocator: "" for glibc (older readings have none), "jemalloc" or "tcmalloc"
	Allocator string `json:"allocator,omitempty"`
	CostNs    int64  `json:"cost_ns"`
	// jemalloc: arenas configured (opt.narenas plus any made since); arenas never used are not listed
	NArenas   int       `json:"narenas,omitempty"`
	TC        *TCCaches `json:"tc,omitempty"`
	Truncated bool      `json:"truncated,omitempty"` // more arenas than fit the ring's aux area: the list is cut
	Arenas    []Arena   `json:"arenas"`
	// process-wide, from malloc_info's closing totals
	MmapChunks int64 `json:"mmap_chunks"` // allocations served by their own mmap (not in any arena)
	Mmapped    int64 `json:"mmapped"`
	Size       int64 `json:"size"`     // sum of arena sizes
	MaxSize    int64 `json:"max_size"` // sum of the arenas' high-water marks
	Free       int64 `json:"free"`
	Top        int64 `json:"top"` // of Free, in the arenas' top chunks
}

// Arena is one malloc_info <heap>: nr 0 is the main arena (brk heap), the others are mmapped arenas made of
// sub-heaps (64 MiB each by default).
type Arena struct {
	N          int   `json:"n"`
	Size       int64 `json:"size"`     // obtained from the OS (system current)
	MaxSize    int64 `json:"max_size"` // its high-water mark (system max)
	Free       int64 `json:"free"`     // free chunks, fast + rest
	FastFree   int64 `json:"fast_free,omitempty"`
	FreeChunks int64 `json:"free_chunks"`
	Subheaps   int64 `json:"subheaps,omitempty"`
	// free bytes in the bins by chunk size: < 1 KiB, 1 KiB .. 128 KiB, >= 128 KiB (whole pages malloc_trim can
	// release); the top chunk is apart (Top)
	FreeSmall int64 `json:"free_small"`
	FreeMid   int64 `json:"free_mid"`
	FreeLarge int64 `json:"free_large"`
	Largest   int64 `json:"largest"` // upper bound of the largest free chunk in the bins (its bin's "to")
	// Top is the arena's top chunk: free space at its end, counted in Free but not in the bins. glibc gives it back
	// by itself once it exceeds the trim threshold (128 KiB, or twice the dynamic mmap threshold: up to 64 MiB).
	Top int64 `json:"top"`

	// jemalloc (bytes; jemalloc counts pages, converted with its page size)
	Threads      int   `json:"threads,omitempty"`  // threads assigned to the arena
	Active       int64 `json:"active,omitempty"`   // pages holding live allocations
	Small        int64 `json:"small,omitempty"`    // allocated in small size classes (slabs)
	Large        int64 `json:"large,omitempty"`    // allocated in large extents
	Dirty        int64 `json:"dirty,omitempty"`    // freed pages not yet purged: in RSS, returned after dirty_decay_ms
	Muzzy        int64 `json:"muzzy,omitempty"`    // purged lazily (MADV_FREE): the kernel takes them under pressure
	Mapped       int64 `json:"mapped,omitempty"`   // mapped by the arena
	Retained     int64 `json:"retained,omitempty"` // address space kept after its pages went back to the OS (not in RSS)
	Resident     int64 `json:"resident,omitempty"` // resident pages, metadata included
	Base         int64 `json:"base,omitempty"`     // metadata
	DirtyDecayMs int64 `json:"dirty_decay_ms,omitempty"`
	MuzzyDecayMs int64 `json:"muzzy_decay_ms,omitempty"`
}

// TCCaches is where Google tcmalloc (MongoDB 8.0+) keeps freed memory, from serverStatus({tcmalloc: 2}): a cache
// per CPU when its per-CPU mode is on (else one per thread), then the transfer and central caches shared by all,
// then the page heap. Held is everything it holds beyond what the server uses: these caches, its metadata, and
// the space lost to rounding objects up to their size class.
type TCCaches struct {
	PerCPU       bool       `json:"per_cpu"`
	MaxPerCPU    int64      `json:"max_per_cpu,omitempty"` // maxPerCPUCacheSizeBytes
	ThreadCaches int64      `json:"thread_caches,omitempty"`
	InUse        int64      `json:"in_use"`   // generic.bytes_in_use_by_app
	Physical     int64      `json:"physical"` // generic.physical_memory_used
	Held         int64      `json:"held"`     // tcmalloc.total_bytes_held (physical - in use)
	CPUFree      int64      `json:"cpu_free"`
	ThreadFree   int64      `json:"thread_free"`
	TransferFree int64      `json:"transfer_free"` // transfer + sharded transfer caches
	CentralFree  int64      `json:"central_free"`
	PageHeapFree int64      `json:"pageheap_free"`
	Unmapped     int64      `json:"unmapped"`
	Metadata     int64      `json:"metadata"`
	ReleaseRate  int64      `json:"release_rate"` // bytes/s tcmalloc returns to the OS in the background (0 = off)
	CPUs         []CPUCache `json:"cpus,omitempty"`
	// Warnings: mongod's startup warnings about its allocator (rseq keeping per-CPU caches off, THP settings)
	Warnings []string `json:"warnings,omitempty"`
}

// CPUCache is one CPU's tcmalloc cache. The counters are per second since the previous reading (0 in the first).
type CPUCache struct {
	CPU       int     `json:"cpu"`
	Used      int64   `json:"used"`      // free objects cached, ready for the next allocations on this CPU
	Allocated int64   `json:"allocated"` // capacity given to its size classes
	Capacity  int64   `json:"capacity"`
	Overflow  float64 `json:"overflow,omitempty"`  // frees that found the cache full (objects went on to the shared caches)
	Underflow float64 `json:"underflow,omitempty"` // allocations that found it empty
	Reclaim   float64 `json:"reclaim,omitempty"`   // times an idle cache was emptied
}

// HeapStats is the allocator's own view of its heap, taken inside the target by libmhp: glibc (mallinfo2, all
// arenas), jemalloc (mallctl stats.*) or tcmalloc (MallocExtension properties). InUse and Free mean the same for
// all three; the other fields belong to one allocator.
type HeapStats struct {
	Allocator string `json:"allocator"`     // "glibc", "jemalloc", "tcmalloc"
	Via       string `json:"via,omitempty"` // "" (libmhp, inside the target) or "serverStatus" (MongoDB's own report)
	InUse     int64  `json:"in_use"`        // bytes the program holds (glibc: in arenas only, see Mmapped; tcache entries count as in use)
	Free      int64  `json:"free"`          // free memory the allocator keeps: not returned to the OS, still in RSS
	CostNs    int64  `json:"cost_ns"`       // time the query took in the target

	// glibc
	Arena      int64 `json:"arena,omitempty"`       // bytes obtained via brk/heaps for arenas (excl. mmapped chunks)
	FastFree   int64 `json:"fast_free,omitempty"`   // part of Free in fastbins
	FreeChunks int64 `json:"free_chunks,omitempty"` // number of free chunks (fragmentation indicator)
	Mmapped    int64 `json:"mmapped,omitempty"`     // large allocations served by mmap
	MmapChunks int64 `json:"mmap_chunks,omitempty"`
	Releasable int64 `json:"releasable,omitempty"` // top-most free space malloc_trim could release

	// jemalloc: Free = Resident - InUse - Metadata (unused space in active pages, plus dirty pages)
	Active   int64 `json:"active,omitempty"`   // pages holding live allocations
	Metadata int64 `json:"metadata,omitempty"` // jemalloc's own bookkeeping
	Resident int64 `json:"resident,omitempty"` // physically resident pages mapped by jemalloc
	Mapped   int64 `json:"mapped,omitempty"`   // active extents mapped
	Retained int64 `json:"retained,omitempty"` // address space kept after its pages were returned to the OS (not in RSS)

	// tcmalloc: Free = PageHeapFree + CentralFree + TransferFree + ThreadFree
	HeapSize     int64 `json:"heap_size,omitempty"`     // obtained from the OS (includes PageHeapUnmapped)
	PageHeapFree int64 `json:"pageheap_free,omitempty"` // free pages, still mapped
	Unmapped     int64 `json:"unmapped,omitempty"`      // free pages returned to the OS (not in RSS)
	CentralFree  int64 `json:"central_free,omitempty"`  // free objects in the central lists
	TransferFree int64 `json:"transfer_free,omitempty"` // ... in the transfer caches
	ThreadFree   int64 `json:"thread_free,omitempty"`   // ... in the per-thread caches
	CPUFree      int64 `json:"cpu_free,omitempty"`      // ... in the per-CPU caches (Google tcmalloc)
}

// PFSStats is what the server's own accounting claims (optional reference, not ground truth): Performance Schema,
// or on MariaDB without it, Memory_used and the connections' MEMORY_USED.
type PFSStats struct {
	Source     string            `json:"source"`                // "performance_schema", "mariadb" or "mongodb" (serverStatus)
	MemoryUsed int64             `json:"memory_used,omitempty"` // MariaDB: the Memory_used status variable; MongoDB: mem.resident
	Total      int64             `json:"total"`
	ByArea     map[string]int64  `json:"by_area"` // e.g. innodb, sql, performance_schema
	Threads    map[int]PFSThread `json:"-"`       // by OS thread id
	// Counters are cumulative server counters (connections opened, requests, statements...): what a growing stack
	// is compared with, to tell how many bytes it keeps per event.
	Counters map[string]int64 `json:"counters,omitempty"`
	// Instruments: Performance Schema memory instruments holding memory now, by event name (memory/innodb/memory);
	// the leak report fits them like stacks. Not sent to the UI (a few hundred per view).
	Instruments map[string]int64 `json:"-"`
}

type PFSThread struct {
	Name     string `json:"name"`
	ConnID   int64  `json:"conn_id"`
	User     string `json:"user"`
	Command  string `json:"command"`
	Bytes    int64  `json:"bytes"`
	MaxBytes int64  `json:"max_bytes,omitempty"` // MariaDB: MAX_MEMORY_USED of the connection
}

// Source produces ticks until ctx is done or the target goes away.
type Source interface {
	Run(ctx context.Context, out chan<- Tick) error
}
