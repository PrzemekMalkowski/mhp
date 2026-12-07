package agg

import (
	"testing"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/classify"
	"github.com/PrzemekMalkowski/mhp/internal/model"
)

func TestNUMAView(t *testing.T) {
	cls, _ := classify.New("")
	a := New(cls, 60)
	bp := []string{"main", "buf_pool_init", "malloc"}
	conn := []string{"start_thread", "handle_connection", "malloc"}
	now := time.Unix(1000, 0)
	a.Ingest(model.Tick{T: now, Threads: []model.ThreadStat{{TID: 1, Comm: "mysqld", Processor: 1}, {TID: 2, Comm: "conn", Processor: 6}, {TID: 3, Comm: "conn", Processor: 7}},
		NUMA:   &model.NUMAStats{Nodes: []model.NUMANode{{ID: 0, CPUs: "0-3"}, {ID: 1, CPUs: "4-7"}}},
		Allocs: []model.AllocDelta{{Stack: bp, TID: 1, Alloc: 1000}, {Stack: conn, TID: 2, Alloc: 400}}})
	v := a.Snapshot(now)
	if v.NUMA == nil || v.NUMA.Threads[0] != 1 || v.NUMA.Threads[1] != 2 || v.NUMA.Traced != nil || v.Top[0].Nodes != nil {
		t.Fatalf("before a node report: %+v", v.NUMA)
	}
	// node report: the buffer pool 3/4 on node 0, 1/4 not resident; connection memory on node 1
	a.Ingest(model.Tick{Nodes: &model.NodeReport{T: 1, Pages: 3, Stacks: []model.StackNodes{
		{Stack: bp, Bytes: map[int]int64{0: 750, -1: 250}}, {Stack: conn, Bytes: map[int]int64{1: 400}}}}})
	// the buffer pool has grown since: its shares apply to its live bytes now
	a.Ingest(model.Tick{Allocs: []model.AllocDelta{{Stack: bp, TID: 1, Alloc: 1000}}})
	v = a.Snapshot(now.Add(time.Second))
	if v.NUMA.Traced[0] != 750 || v.NUMA.Traced[1] != 400 || v.NUMA.Traced[-1] != 250 || v.NUMA.TracedPages != 3 {
		t.Fatalf("traced by node %v", v.NUMA.Traced)
	}
	if v.Top[0].Live != 2000 || v.Top[0].Nodes[0] != 1500 || v.Top[0].Nodes[-1] != 500 {
		t.Fatalf("top row %+v", v.Top[0])
	}
	val := func(f Filter) map[string]int64 {
		m := map[string]int64{}
		for _, s := range a.Stacks(f) {
			m[s.Frames[1]] = s.Value
		}
		return m
	}
	if m := val(Filter{Node: "0"}); m["buf_pool_init"] != 1500 || m["handle_connection"] != 0 {
		t.Fatalf("node 0: %v", m)
	}
	if m := val(Filter{Node: "1"}); m["handle_connection"] != 400 || m["buf_pool_init"] != 0 {
		t.Fatalf("node 1: %v", m)
	}
	if m := val(Filter{Node: "1", Metric: "alloc"}); m["buf_pool_init"] != 2000 {
		t.Fatalf("node filter applies to live only: %v", m)
	}
	// offline copies keep the node report
	b := Restore(a.Export())
	if s := b.Stacks(Filter{Node: "0"}); len(s) != 1 || s[0].Value != 1500 {
		t.Fatalf("restored: %+v", s)
	}
}
