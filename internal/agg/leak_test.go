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

// TestLeakMergedAndPFS: PS-12266 / MySQL Bug #121976. One leak, two stacks: multi_value_data::copy duplicates the
// values through mem_heap_dup and allocates their array through multi_value_data::alloc. They are one row, shown
// from multi_value_data::copy; the bytes follow the rows updated in one table, not Com_update (another table's
// updates come and go), and Performance Schema's memory/innodb/memory grows alongside.
func TestLeakMergedAndPFS(t *testing.T) {
	cls, _ := classify.NewFor("", "mysql")
	a := New(cls, 60)
	base := []string{"start_thread", "handle_connection", "row_update_for_mysql_using_upd_graph", "row_upd_step", "row_upd_clust_step", "row_upd_store_row", "dfield_multi_value_dup", "multi_value_data::copy"}
	dup := append(append([]string{}, base...), "mem_heap_dup", "mem_heap_add_block", "mem_heap_create_block", "malloc")
	arr := append(append([]string{}, base...), "multi_value_data::alloc", "mem_heap_zalloc", "mem_heap_add_block", "mem_heap_create_block", "malloc")
	t0 := time.Unix(1_800_000_000, 0)
	var leaky, ok, held int64
	var v live.View
	for s := 0; s <= 600; s += 5 {
		now := t0.Add(time.Duration(s) * time.Second)
		n := 1500 + int64(600*math.Sin(float64(s)/40)) // t_leak updates in these 5 s
		leaky += n
		ok += 1500 + int64(1200*math.Cos(float64(s)/23)) // t_ok updates vary on their own
		held += n * 2800
		a.Ingest(model.Tick{T: now, Allocs: []model.AllocDelta{
			{Stack: dup, TID: -1, Alloc: n * 2200},
			{Stack: arr, TID: -1, Alloc: n * 600},
		}, PFS: &model.PFSStats{Source: "performance_schema", Total: 1 << 30,
			Counters:    map[string]int64{"Com_update": leaky + ok, "Questions": leaky + ok, "Bytes_received": 900 * (leaky + ok), "Connections": int64(s / 5), "rows updated in db.t_leak": leaky, "rows updated in db.t_ok": ok},
			Instruments: map[string]int64{"memory/innodb/memory": 1<<20 + held, "memory/sql/THD::main_mem_root": 3 << 20}}})
		v = a.Snapshot(now)
	}
	r := v.Leaks
	if r == nil || len(r.Stacks) != 1 {
		t.Fatalf("want the two stacks as one row: %+v", r)
	}
	row := r.Stacks[0]
	t.Logf("%s merged %d live %d per event %+v", row.Stack[len(row.Stack)-5:], row.Merged, row.Live, row.PerEvent)
	if row.Merged != 2 || row.Stack[len(row.Stack)-5] != "multi_value_data::copy" || row.Freed != 0 {
		t.Errorf("want 2 stacks merged, shown through mem_heap_dup: %+v", row)
	}
	if len(row.PerEvent) != 1 || row.PerEvent[0].Counter != "rows updated in db.t_leak" || math.Abs(row.PerEvent[0].Bytes-2800) > 50 {
		t.Errorf("want only ~2800 B per row updated in db.t_leak: %+v", row.PerEvent)
	}
	if len(r.PFS) != 1 || r.PFS[0].Name != "memory/innodb/memory" || r.PFS[0].Growth < 300<<20 {
		t.Errorf("want memory/innodb/memory growing: %+v", r.PFS)
	}
}

// TestPerEventBytesTie: one statement brings so many bytes, so Bytes_received fits exactly as well as Com_update;
// the statements go first.
func TestPerEventBytesTie(t *testing.T) {
	h := &leakHist{}
	var y []float64
	var c int64
	for i := 0; i < 20; i++ {
		c += 2000 + int64(i%4)*900
		h.t = append(h.t, int64(i)*10000)
		h.counters = append(h.counters, map[string]int64{"Bytes_received": c * 2400, "Com_update": c})
		y = append(y, float64(c)*1000)
	}
	if pe := h.perEvent(y, 0); len(pe) == 0 || pe[0].Counter != "Com_update" {
		t.Fatalf("want Com_update first: %+v", pe)
	}
}

// TestLeakInStep: the load drops to a fiftieth (8 threads, then 2 with other work in between), so the leak's
// rate over time bends and a straight line over time fits badly; it still keeps 2.8 KB per row updated in one
// table, whose rate varied. A suspect, with a note saying why.
func TestLeakInStep(t *testing.T) {
	cls, _ := classify.NewFor("", "mysql")
	a := New(cls, 60)
	st := []string{"start_thread", "handle_connection", "row_upd_store_row", "dfield_multi_value_dup", "multi_value_data::copy", "mem_heap_dup", "mem_heap_add_block", "mem_heap_create_block", "malloc"}
	t0 := time.Unix(1_800_000_000, 0)
	var upd, other int64
	var v live.View
	for s := 0; s <= 360; s += 5 {
		now := t0.Add(time.Duration(s) * time.Second)
		n := int64(5000)
		if s > 250 { // inside the recent half, which the rate over time is fitted on
			n = 100
		}
		n += int64(s*37%11) * 30
		upd += n
		other += 5000
		a.Ingest(model.Tick{T: now, Allocs: []model.AllocDelta{{Stack: st, TID: -1, Alloc: n * 2800}},
			PFS: &model.PFSStats{Total: 1 << 30, Counters: map[string]int64{"rows updated in db.t_leak": upd, "Com_select": other}}})
		v = a.Snapshot(now)
	}
	r := v.Leaks
	if r == nil || len(r.Stacks) != 1 {
		t.Fatalf("want one suspect: %+v", r)
	}
	row := r.Stacks[0]
	t.Logf("R² over time %.2f · %s · %+v", row.R2, row.Note, row.PerEvent)
	if row.R2 >= leakR2 || !strings.Contains(row.Note, "grows in step with rows updated in db.t_leak") {
		t.Errorf("want a bent series found through its counter: %+v", row)
	}
}

// TestLeakHelperJoins: the helper's share of a leak wobbles (it also holds working memory that comes and goes), so
// alone it is no suspect; it still joins the leak's row.
func TestLeakHelperJoins(t *testing.T) {
	cls, _ := classify.NewFor("", "mysql")
	a := New(cls, 60)
	base := []string{"start_thread", "handle_connection", "row_upd_store_row", "dfield_multi_value_dup", "multi_value_data::copy"}
	dup := append(append([]string{}, base...), "mem_heap_dup", "mem_heap_create_block", "malloc")
	arr := append(append([]string{}, base...), "multi_value_data::alloc", "mem_heap_zalloc", "mem_heap_create_block", "malloc")
	t0 := time.Unix(1_800_000_000, 0)
	var v live.View
	for s := 0; s <= 600; s += 5 {
		now := t0.Add(time.Duration(s) * time.Second)
		d := []model.AllocDelta{{Stack: dup, TID: -1, Alloc: 4 << 20}, {Stack: arr, TID: -1, Alloc: 1 << 20}}
		if s/5%8 == 0 {
			d[1].Alloc += 60 << 20 // working memory, held for 20 s
		} else if s/5%8 == 4 {
			d[1].Free = 60 << 20
		}
		a.Ingest(model.Tick{T: now, Allocs: d, PFS: &model.PFSStats{Total: 1 << 30}})
		v = a.Snapshot(now)
	}
	r := v.Leaks
	if r == nil || len(r.Stacks) != 1 || r.Stacks[0].Merged != 2 {
		t.Fatalf("want one row of 2 stacks: %+v", r)
	}
}

// TestReleaseWobble: right after a big release, a few MiB that come and go must not pass for the release.
func TestReleaseWobble(t *testing.T) {
	h := &leakHist{}
	var y []float64
	for i := 0; i < 30; i++ {
		h.t = append(h.t, int64(i)*10000)
		v := int64(i) * 20 << 20 // grows to 280 MiB, released at point 15, grows back
		if i >= 15 {
			v = int64(i-15) * 10 << 20
		}
		y = append(y, float64(v))
	}
	y[16], y[17] = 7<<20, 1<<20 // then 7 -> 1 MiB: 6 MiB, more than a quarter of what was held just before
	if i, d := h.release(y, 4<<20); i != 15 || d < 270<<20 {
		t.Fatalf("want the 280 MiB release at point 15, got %d MiB at %d", d>>20, i)
	}
}
