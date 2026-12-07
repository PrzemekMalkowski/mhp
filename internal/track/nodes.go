package track

import (
	"math/rand/v2"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// NodeEvery is how often tracers report the NUMA node of their live samples (Tick.Nodes).
const NodeEvery = 10 * time.Second

// NodeBudget bounds the pages asked about per report. Each sampled allocation is one page (a random one of the
// block); a tracked mapping gets one random page in each of k equal steps, k in proportion to its size. Beyond the budget an even spread of
// the samples stands for all of them (weights scaled up).
var NodeBudget = 1 << 18

// nodeBatch: pages per move_pages call
const nodeBatch = 4096

var pageSz = uint64(os.Getpagesize())

// NodesDue returns where the live samples are every NodeEvery (nil in between, or without NUMA), for Tick.Nodes.
func (t *Tracker) NodesDue(now time.Time) *model.NodeReport {
	if !t.NUMA || now.Sub(t.lastNodes) < NodeEvery {
		return nil
	}
	t.lastNodes = now
	return t.Nodes(now)
}

type nodeQ struct {
	key    string
	weight int64
}

// Nodes asks the kernel which node holds a random page of each live sample (and random pages spread over each tracked
// mapping), and sums the samples' weights per stack and node.
func (t *Tracker) Nodes(now time.Time) *model.NodeReport {
	start := time.Now()
	rep := &model.NodeReport{T: now.UnixMilli()}
	var regLen uint64
	for _, r := range t.regions {
		regLen += r.len
	}
	budget := NodeBudget
	ptrBudget := budget
	if regLen > 0 {
		ptrBudget = budget / 2
	}
	stride := 1
	if len(t.ptrs) > ptrBudget {
		stride = (len(t.ptrs) + ptrBudget - 1) / ptrBudget
		rep.Scaled = true
	}
	pages := make([]uintptr, 0, min(len(t.ptrs)/stride+1, ptrBudget)+min(budget-ptrBudget, int(regLen/pageSz)+len(t.regions)))
	qs := make([]nodeQ, 0, cap(pages))
	i := 0
	for p, l := range t.ptrs {
		i++
		if i%stride != 0 {
			continue
		}
		if l.addr != 0 {
			p = l.addr
		}
		if l.size > pageSz { // a random page of it, not always the first: a large block can span nodes
			p += rand.Uint64N(l.size)
		}
		pages = append(pages, uintptr(p&^(pageSz-1)))
		qs = append(qs, nodeQ{l.key, l.weight * int64(stride)})
	}
	if regLen > 0 {
		left := budget - len(pages)
		for _, r := range t.regions {
			np := r.len / pageSz
			if np == 0 {
				continue
			}
			k := max(1, min(np, uint64(float64(left)*float64(r.len)/float64(regLen))))
			step := np / k
			w := int64(r.len / k)
			// one random page in each step: a fixed offset would alias with a page-by-page pattern (interleaving
			// puts every other page on the other node, so an even step saw only one node's pages)
			for j := uint64(0); j < k; j++ {
				pages = append(pages, uintptr(r.start+(j*step+rand.Uint64N(step))*pageSz))
				qs = append(qs, nodeQ{r.key, w})
			}
		}
	}
	rep.Pages = len(pages)
	status := pageNodes(t.PID, pages)
	by := map[string]map[int]int64{}
	for i, q := range qs {
		n := int(status[i])
		switch {
		case n >= 0:
		case n == -int(syscall.ENOENT):
			n = -1 // not resident
		default:
			continue // gone since (EFAULT) or not ours to ask
		}
		m := by[q.key]
		if m == nil {
			m = map[int]int64{}
			by[q.key] = m
		}
		m[n] += q.weight
	}
	rep.Stacks = make([]model.StackNodes, 0, len(by))
	for k, m := range by {
		rep.Stacks = append(rep.Stacks, model.StackNodes{Stack: t.stacks[k], Bytes: m})
	}
	rep.CostNs = int64(time.Since(start))
	return rep
}

// pageNodes returns the node of each page of pid (move_pages with no target nodes moves nothing and reports where
// each page is), or a negative errno per page. A failing call marks its whole batch -EFAULT.
func pageNodes(pid int, pages []uintptr) []int32 {
	status := make([]int32, len(pages))
	for off := 0; off < len(pages); off += nodeBatch {
		end := min(off+nodeBatch, len(pages))
		_, _, e := unix.Syscall6(unix.SYS_MOVE_PAGES, uintptr(pid), uintptr(end-off),
			uintptr(unsafe.Pointer(&pages[off])), 0, uintptr(unsafe.Pointer(&status[off])), 0)
		if e != 0 {
			for i := off; i < end; i++ {
				status[i] = -int32(syscall.EFAULT)
			}
		}
	}
	return status
}
