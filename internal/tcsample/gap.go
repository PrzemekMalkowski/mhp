package tcsample

import (
	"sync"

	"github.com/PrzemekMalkowski/mhp/internal/classify"
	"github.com/PrzemekMalkowski/mhp/internal/model"
	"github.com/PrzemekMalkowski/mhp/internal/track"
)

// Gap accounts for the memory tcmalloc holds for the program that no sample stands for. There is always some:
//   - what was allocated before sampling was switched on (mhp watch on a running mongod);
//   - what a thread allocated while its sampler still waited out the "sampling off" interval: with sampling off,
//     tcmalloc's per-thread sampler looks at the setting again only after 128 MiB of that thread's allocations, so
//     after switching it on, a thread that allocates little takes long to sample at all. mongod's startup sets the
//     interval to 0 for a moment before the configured one applies, so even a mongod started with sampling on misses
//     part of what its main thread allocates at startup (about 90 MiB for 8.0 here).
//
// The server's own counters say how much there is in all: tcmalloc's allocated bytes and WiredTiger's cache size
// (serverStatus). What they count beyond the samples is shown as two entries without stacks, the WiredTiger cache part
// and the rest. An entry moves only into the range of the last two readings, so one reading taken just before or after
// a burst (sampled at once, counted by the server a moment later) does not swing it.
type Gap struct {
	mu     sync.Mutex
	alloc  int64 // tcmalloc generic.current_allocated_bytes
	wt     int64 // wiredTiger.cache."bytes currently in the cache"
	fresh  bool  // a reading not used yet
	seen   int
	cur    [2]int64 // what the entries hold now: WiredTiger cache, the rest
	prev   [2]int64 // the previous reading's values
	Subsys string   // the sub-system WiredTiger's allocations are counted in by the classifier
}

// Update gives the server's latest totals (from serverStatus).
func (g *Gap) Update(allocated, wtCache int64) {
	g.mu.Lock()
	g.alloc, g.wt, g.fresh = allocated, wtCache, true
	g.mu.Unlock()
}

// Now returns what the two entries hold (WiredTiger cache, the rest); ok false before the first reading.
func (g *Gap) Now() (int64, int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cur[0], g.cur[1], g.seen > 0
}

var gapStacks = [2][]string{
	{classify.NotSampled, classify.NotSampledWTCache},
	{classify.NotSampled, classify.NotSampledOther},
}

func (g *Gap) deltas(tr *track.Tracker) []model.AllocDelta {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.fresh {
		return nil
	}
	g.fresh = false
	wt := min(max(0, g.wt-tr.AreaTotal(g.Subsys)), g.alloc)
	now := [2]int64{wt, max(0, g.alloc-tr.Total()-wt)}
	g.seen++
	if g.seen == 1 {
		g.prev = now
	}
	var out []model.AllocDelta
	for i := range now {
		lo, hi := min(now[i], g.prev[i]), max(now[i], g.prev[i])
		g.prev[i] = now[i]
		n := min(max(g.cur[i], lo), hi)
		if g.seen == 1 {
			n = now[i]
		}
		if d := n - g.cur[i]; d != 0 {
			dl := model.AllocDelta{Kind: model.KindBefore, Stack: gapStacks[i], Thread: classify.NotSampledThread}
			if d > 0 {
				dl.Alloc = d
			} else {
				dl.Free = -d
			}
			out = append(out, dl)
			g.cur[i] = n
		}
	}
	return out
}
