package agg

import (
	"github.com/PrzemekMalkowski/mhp/internal/live"
	"github.com/PrzemekMalkowski/mhp/internal/model"
	"github.com/PrzemekMalkowski/mhp/internal/procfs"
)

// nodeBytes is a stack's live sampled bytes by NUMA node (-1: not resident), from the latest node report.
type nodeBytes map[int]int64

// share scales live (a stack's live bytes now) by the stack's share on node in the report; 0 when the stack was
// not in it.
func (nb nodeBytes) share(live int64, node int) int64 {
	var tot int64
	for _, b := range nb {
		tot += b
	}
	if tot <= 0 {
		return 0
	}
	return int64(float64(live) * float64(nb[node]) / float64(tot))
}

// scaled is nb scaled to live (a stack's live bytes now); nil when the stack was not in the report.
func (nb nodeBytes) scaled(live int64) map[int]int64 {
	if len(nb) == 0 {
		return nil
	}
	out := make(map[int]int64, len(nb))
	for n := range nb {
		out[n] = nb.share(live, n)
	}
	return out
}

func (a *Agg) setNodes(r *model.NodeReport) {
	m := make(map[int]nodeBytes, len(r.Stacks))
	for _, s := range r.Stacks {
		sid := a.sid(s.Stack)
		nb := m[sid]
		if nb == nil {
			nb = nodeBytes{}
			m[sid] = nb
		}
		for n, b := range s.Bytes {
			nb[n] += b
		}
	}
	a.nodes = m
	a.nodeRep = *r
	a.nodeRep.Stacks = nil
}

// numaView builds the view's NUMA part: the latest reading, where the threads run (by the CPU they last ran on),
// and where the traced live memory is (the latest node report). Called under the lock.
func (a *Agg) numaView() *live.NUMAView {
	if a.numa == nil {
		return nil
	}
	v := &live.NUMAView{NUMAStats: a.numa, Threads: map[int]int{}, CPU: map[int]float64{}}
	cpuNode := procfs.CPUNodes(a.numa.Nodes)
	for _, th := range a.threads {
		if !th.alive {
			continue
		}
		n, ok := cpuNode[th.cur.Processor]
		if !ok {
			continue
		}
		v.Threads[n]++
		v.CPU[n] += th.cpuPct
	}
	if a.nodes != nil {
		v.Traced = map[int]int64{}
		for _, nb := range a.nodes {
			for n, b := range nb {
				v.Traced[n] += b
			}
		}
		r := a.nodeRep
		v.TracedT, v.TracedCostNs, v.TracedPages, v.TracedScaled = r.T, r.CostNs, r.Pages, r.Scaled
	}
	return v
}
