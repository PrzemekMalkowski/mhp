package agg

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/classify"
	"github.com/PrzemekMalkowski/mhp/internal/live"
	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// TestLeakReport: 10 min of a mongod with four stacks: a leak that keeps 512 B per connection opened (connections
// open at a varying rate; requests at an even one), WiredTiger cache pages filling a cache below its maximum, a
// WiredTiger stack outside the cache that grows while the cache does not (a WiredTiger leak), and working memory
// that comes and goes.
func TestLeakReport(t *testing.T) {
	cls, _ := classify.NewFor("", "mongodb")
	a := New(cls, 60)
	leak := []string{"__clone3", "mongo::transport::SessionWorkflow::~SessionWorkflow", "mongo::OperationIdManager::eraseClientFromMap", "malloc"}
	cache := []string{"__clone3", "__wt_page_in_func", "__wt_page_alloc", "__wt_calloc", "calloc"}
	wtLeak := []string{"__clone3", "__session_open_cursor", "__wt_strndup", "__wt_malloc", "malloc"}
	work := []string{"__clone3", "mongo::ServiceEntryPointCommon::handleRequest", "mongo::BufBuilder::grow", "malloc"}
	t0 := time.Unix(1_800_000_000, 0)
	var conns, reqs, wt int64
	var v live.View
	for s := 0; s <= 600; s += 5 {
		now := t0.Add(time.Duration(s) * time.Second)
		c := int64(2000 + 1500*math.Sin(float64(s)/60)) // connections per 5 s
		conns += c
		reqs += 20000
		wt += 1 << 20 // the cache grows 1 MiB per 5 s, to 120 MiB of 512
		d := []model.AllocDelta{
			{Stack: leak, TID: -1, Alloc: c * 512},
			{Stack: cache, TID: -1, Alloc: 1 << 20},
			{Stack: wtLeak, TID: -1, Alloc: 256 << 10},
			{Stack: work, TID: -1, Alloc: 8 << 20, Free: 8 << 20},
		}
		if s == 0 {
			d[3].Free = 0
		}
		a.Ingest(model.Tick{T: now, Allocs: d, PFS: &model.PFSStats{Source: "mongodb", Total: 1 << 30,
			ByArea:   map[string]int64{"WiredTiger cache": wt, "WiredTiger cache, configured maximum": 512 << 20},
			Counters: map[string]int64{"connections.totalCreated": conns, "network.numRequests": reqs}}})
		if s == 300 {
			a.Ingest(model.Tick{Ages: []model.StackAge{{Stack: leak, Bytes: [4]int64{1, 2, 0, 0}}}})
		}
		v = a.Snapshot(now)
	}
	r := v.Leaks
	if r == nil || r.Note != "" {
		t.Fatalf("no verdict: %+v", r)
	}
	byLeaf := map[string]live.LeakRow{}
	for _, row := range r.Stacks {
		byLeaf[row.Stack[len(row.Stack)-2]] = row
		t.Logf("%-36s %-8s %6.0f KiB/min R² %.2f freed %.2f %v %s", row.Stack[len(row.Stack)-2], row.State, row.Rate*60/1024, row.R2, row.Freed, row.PerEvent, row.Note)
	}
	l, ok := byLeaf["mongo::OperationIdManager::eraseClientFromMap"]
	if !ok || l.State != "growing" || l.Freed != 0 || len(l.PerEvent) == 0 {
		t.Fatalf("leak not reported as growing: %+v", l)
	}
	if pe := l.PerEvent[0]; pe.Counter != "connections.totalCreated" || math.Abs(pe.Bytes-512) > 5 || pe.Steady {
		t.Errorf("per event: %+v, want ~512 B per connections.totalCreated", l.PerEvent)
	}
	if len(l.Ages) != 4 || l.Ages[1] != 2 {
		t.Errorf("ages %v", l.Ages)
	}
	if c := byLeaf["__wt_calloc"]; c.State != "bounded" {
		t.Errorf("cache pages: %+v, want bounded", c)
	}
	if w := byLeaf["__wt_malloc"]; w.State != "growing" {
		t.Errorf("WiredTiger memory outside the cache: %+v, want growing", w)
	}
	if _, ok := byLeaf["mongo::BufBuilder::grow"]; ok {
		t.Errorf("working memory reported as a leak")
	}
	if len(r.Areas) == 0 {
		t.Errorf("no areas")
	}
}

// TestLeakThin: the history keeps at most leakPoints points, doubling the step.
func TestLeakThin(t *testing.T) {
	cls, _ := classify.New("")
	a := New(cls, 60)
	st := []string{"main", "f", "malloc"}
	t0 := time.Unix(1_800_000_000, 0)
	for s := 0; s <= 3*3600; s += 10 {
		a.Ingest(model.Tick{Allocs: []model.AllocDelta{{Stack: st, Alloc: 100 << 10}}})
		a.Snapshot(t0.Add(time.Duration(s) * time.Second))
	}
	h := &a.leaks
	if len(h.t) > leakPoints || h.step < 80*time.Second {
		t.Fatalf("%d points, step %s", len(h.t), h.step)
	}
	for _, v := range h.live {
		if len(v) != len(h.t) {
			t.Fatalf("series of %d points, %d times", len(v), len(h.t))
		}
	}
	if h.t[0] != t0.UnixMilli() {
		t.Errorf("first point %d", h.t[0])
	}
}

// TestLeakWiredTigerOutsideCache: a WiredTiger stack grows while the cache holds steady below its maximum (pages
// only move between stacks): the cache pages are bounded, the growing stack is a suspect.
func TestLeakWiredTigerOutsideCache(t *testing.T) {
	cls, _ := classify.NewFor("", "mongodb")
	a := New(cls, 60)
	ckpt := []string{"__clone3", "__wt_checkpoint", "__wt_blkcache_read", "__wt_buf_grow_worker", "realloc"}
	pages := []string{"__clone3", "__wt_page_in_func", "__wt_page_alloc", "__wt_calloc", "calloc"}
	wtLeak := []string{"__clone3", "__session_open_cursor", "__wt_strndup", "__wt_malloc", "malloc"}
	t0 := time.Unix(1_800_000_000, 0)
	var v live.View
	for s := 0; s <= 600; s += 5 {
		d := []model.AllocDelta{
			{Stack: ckpt, TID: -1, Alloc: 512 << 10},
			{Stack: pages, TID: -1, Free: 512 << 10, Alloc: map[bool]int64{true: 200 << 20}[s == 0]},
			{Stack: wtLeak, TID: -1, Alloc: 1 << 20},
		}
		a.Ingest(model.Tick{Allocs: d, PFS: &model.PFSStats{Source: "mongodb", Total: 1 << 30,
			ByArea: map[string]int64{"WiredTiger cache": 300 << 20, "WiredTiger cache, configured maximum": 512 << 20}}})
		v = a.Snapshot(t0.Add(time.Duration(s) * time.Second))
	}
	got := map[string]string{}
	for _, row := range v.Leaks.Stacks {
		got[row.Stack[len(row.Stack)-2]] = row.State
	}
	if got["__wt_malloc"] != "growing" {
		t.Errorf("WiredTiger memory outside the cache: %q, want growing (%v)", got["__wt_malloc"], got)
	}
	if s, ok := got["__wt_buf_grow_worker"]; ok && s != "bounded" {
		t.Errorf("checkpoint reads: %q, want bounded or absent", s)
	}
}

// TestPerEventTogether: counters that rose together are one entry.
func TestPerEventTogether(t *testing.T) {
	h := &leakHist{}
	var y []float64
	for i := 0; i < 20; i++ {
		c := int64(i*i*100 + i*1000)
		h.t = append(h.t, int64(i)*10000)
		h.counters = append(h.counters, map[string]int64{"connections.totalCreated": c, "network.numRequests": c + 3, "other": int64(i) * 50})
		y = append(y, float64(c)*29)
	}
	pe := h.perEvent(y, 0)
	if len(pe) == 0 || pe[0].Counter != "connections.totalCreated = network.numRequests" || math.Abs(pe[0].Bytes-29) > 0.5 {
		t.Fatalf("%+v", pe)
	}
}

// TestPerEventBusier: under an even load every steady counter fits; one that ticks twice per point (mhp's own poll
// opens a connection and a temporary table) can fit a hair better by chance. It ranks after the busy counter.
func TestPerEventBusier(t *testing.T) {
	h := &leakHist{}
	var y []float64
	for i := 0; i < 8; i++ {
		h.t = append(h.t, int64(i)*10000)
		h.counters = append(h.counters, map[string]int64{"Aborted_clients": int64(i) * 2, "Com_update": int64(i)*25000 + int64(i%2)*200})
		y = append(y, float64(i)*4e6)
	}
	pe := h.perEvent(y, 0)
	if len(pe) < 2 || pe[0].Counter != "Com_update" || pe[0].R >= pe[1].R {
		t.Fatalf("want Com_update first although Aborted_clients fits better: %+v", pe)
	}
}

// TestPerEventCoarse: right after a release only a few points remain; a counter that ticked 0-2 times per point
// (Connections, from mhp's own polls) varies by counting noise alone and must not outrank the busy one.
func TestPerEventCoarse(t *testing.T) {
	h := &leakHist{}
	var y []float64
	ticks := []int64{4, 7, 5, 4, 6, 5, 5, 7, 4, 5} // about what mhp's polls open per 10 s point
	var conns, upd int64
	for i, d := range ticks {
		conns += d
		upd += 25000 + int64(i%3)*300
		h.t = append(h.t, int64(i)*10000)
		h.counters = append(h.counters, map[string]int64{"Connections": conns + 1000, "Com_update": upd})
		y = append(y, float64(upd)*150+float64(d)*200000) // the bytes wobble with the connections a little
	}
	pe := h.perEvent(y, 0)
	if len(pe) == 0 || pe[0].Counter != "Com_update" {
		t.Fatalf("want Com_update first: %+v", pe)
	}
}

// TestLeakAfterRelease: memory held per table handle (MySQL Bug #105861) grows, is all freed at once when ANALYZE
// TABLE closes the handles, and grows back. The regrowth is a suspect again, fitted after the release.
func TestLeakAfterRelease(t *testing.T) {
	cls, _ := classify.NewFor("", "mysql")
	a := New(cls, 60)
	st := []string{"start_thread", "handle_connection", "ha_innobase::update_row", "innobase_get_multi_value", "mem_heap_create_block_func", "malloc"}
	t0 := time.Unix(1_800_000_000, 0)
	var upd, held, owed int64
	var v live.View
	for s := 0; s <= 720; s += 5 {
		now := t0.Add(time.Duration(s) * time.Second)
		n := 2500 + int64(300*math.Sin(float64(s)/7)) // updates in these 5 s
		upd += n
		owed += n * 160
		d := model.AllocDelta{Stack: st, TID: -1, Alloc: owed &^ (1<<20 - 1)} // InnoDB takes heap blocks: 1 MiB steps
		owed -= d.Alloc
		held += d.Alloc
		if s == 480 { // ANALYZE TABLE
			d.Free = held
			held = d.Alloc
		}
		a.Ingest(model.Tick{T: now, Allocs: []model.AllocDelta{d}, PFS: &model.PFSStats{Total: 1 << 30, Counters: map[string]int64{"Com_update": upd, "Aborted_clients": int64(s / 5)}}}) // sorts first; like mhp's own poll: one connection per point
		v = a.Snapshot(now)
		if s == 500 && v.Leaks != nil && len(v.Leaks.Stacks) != 0 {
			t.Errorf("20 s after the release: no verdict expected yet, got %+v", v.Leaks.Stacks[0])
		}
	}
	r := v.Leaks
	if r == nil || len(r.Stacks) != 1 {
		t.Fatalf("want one suspect after the regrowth: %+v", r)
	}
	row := r.Stacks[0]
	t.Logf("%s rate %.0f B/s R² %.2f drop %d at %d per event %+v · %s", row.State, row.Rate, row.R2, row.Drop, row.DropAt, row.PerEvent, row.Note)
	if row.State != "growing" || row.Drop < 30<<20 || row.DropAt != t0.Add(480*time.Second).UnixMilli() || !strings.Contains(row.Note, "long-lived") || row.Growth < 18<<20 || row.Growth > 20<<20 {
		t.Errorf("want a growing row with the release noted: %+v", row)
	}
	if len(row.PerEvent) == 0 || row.PerEvent[0].Counter != "Com_update" || math.Abs(row.PerEvent[0].Bytes-160) > 8 {
		t.Errorf("want about 160 bytes per Com_update after the release: %+v", row.PerEvent)
	}
}
