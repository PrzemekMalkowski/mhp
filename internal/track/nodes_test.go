package track

import (
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestNodesSelf asks about this process's own pages: a mapping half touched is half on a node, half not resident.
func TestNodesSelf(t *testing.T) {
	const n = 64 << 20
	m, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	unix.Madvise(m, unix.MADV_NOHUGEPAGE) // whole pages: a huge page would make more than half resident
	for i := 0; i < n/2; i += 4096 {
		m[i] = 1
	}
	base := uint64(uintptr(unsafe.Pointer(&m[0])))
	heap := make([]byte, 4096)
	heap[0] = 1
	tr := New(os.Getpid(), nil)
	tr.stacks["m"], tr.stacks["h"] = []string{"mapping"}, []string{"heap"}
	tr.regions[base] = &region{start: base, len: n, key: "m"}
	tr.ptrs[uint64(uintptr(unsafe.Pointer(&heap[0])))] = live{key: "h", weight: 1000}
	r := tr.Nodes(time.Now())
	by := map[string]map[int]int64{}
	for _, s := range r.Stacks {
		by[s.Stack[0]] = s.Bytes
	}
	var on, off int64
	for node, b := range by["mapping"] {
		if node >= 0 {
			on += b
		} else {
			off += b
		}
	}
	if on+off != n || on < n/2-n/16 || on > n/2+n/16 {
		t.Fatalf("mapping: %v (on a node %d, not resident %d; want about half each): report %+v", by["mapping"], on, off, r)
	}
	if by["heap"][-1] != 0 || len(by["heap"]) != 1 {
		t.Fatalf("heap sample: %v", by["heap"])
	}
	t.Logf("%d pages in %v", r.Pages, time.Duration(r.CostNs))
	if tr.NodesDue(time.Now()) != nil {
		t.Fatal("NodesDue without NUMA")
	}
}

// TestNodesBudget: more samples than the budget are spread, with their weights scaled up.
func TestNodesBudget(t *testing.T) {
	old := NodeBudget
	NodeBudget = 100
	defer func() { NodeBudget = old }()
	buf := make([]byte, 1000*64)
	tr := New(os.Getpid(), nil)
	tr.stacks["h"] = []string{"heap"}
	for i := 0; i < 1000; i++ {
		buf[i*64] = 1
		tr.ptrs[uint64(uintptr(unsafe.Pointer(&buf[i*64])))] = live{key: "h", weight: 10}
	}
	r := tr.Nodes(time.Now())
	if !r.Scaled || r.Pages > 100 {
		t.Fatalf("pages %d, scaled %v", r.Pages, r.Scaled)
	}
	var tot int64
	for _, b := range r.Stacks[0].Bytes {
		tot += b
	}
	if tot != 10000 {
		t.Fatalf("total %d, want 10000", tot)
	}
}

// TestNodesInterleaved: mappings interleaved page by page over two nodes (InnoDB's buffer pool chunks with
// innodb_numa_interleave) must come out about half on each node. An even sampling step lands every sampled page of
// a mapping on the same node, so each mapping counted wholly on one node. Needs two NUMA nodes.
func TestNodesInterleaved(t *testing.T) {
	if _, err := os.Stat("/sys/devices/system/node/node1"); err != nil {
		t.Skip("needs two NUMA nodes")
	}
	old := NodeBudget
	NodeBudget = 32 * 512 // 512 pages of 4096 per mapping: a step of 8
	defer func() { NodeBudget = old }()
	const chunk, nchunk = 16 << 20, 32
	tr := New(os.Getpid(), nil)
	tr.stacks["m"] = []string{"pool"}
	var all []uintptr
	for c := 0; c < nchunk; c++ {
		m, err := unix.Mmap(-1, 0, chunk, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Munmap(m)
		unix.Madvise(m, unix.MADV_NOHUGEPAGE)
		mask := uint64(3)
		if _, _, e := unix.Syscall6(unix.SYS_MBIND, uintptr(unsafe.Pointer(&m[0])), chunk, 3, /* MPOL_INTERLEAVE */
			uintptr(unsafe.Pointer(&mask)), 64, 0); e != 0 {
			t.Skip("mbind:", e)
		}
		for i := 0; i < chunk; i += 4096 {
			m[i] = 1
			all = append(all, uintptr(unsafe.Pointer(&m[i])))
		}
		base := uint64(uintptr(unsafe.Pointer(&m[0])))
		tr.regions[base] = &region{start: base, len: chunk, key: "m"}
	}
	var truth [2]int64
	for _, s := range pageNodes(os.Getpid(), all) {
		if s == 0 || s == 1 {
			truth[s] += 4096
		}
	}
	for try := 0; try < 3; try++ {
		r := tr.Nodes(time.Now())
		b := r.Stacks[0].Bytes
		got := float64(b[0]) / float64(b[0]+b[1])
		want := float64(truth[0]) / float64(truth[0]+truth[1])
		t.Logf("node 0 share: sampled %.3f, all pages %.3f (%d pages asked)", got, want, r.Pages)
		if got < want-0.03 || got > want+0.03 {
			t.Fatalf("sampled node 0 share %.3f, all pages %.3f", got, want)
		}
	}
}
