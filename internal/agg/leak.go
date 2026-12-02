package agg

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/live"
	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// Leak detection: every leakStep the live bytes of each stack (all threads) are appended to a series that covers
// everything since attach. At leakPoints points every other one is dropped and the step doubles, so the history
// stays ~120 points however long mhp runs (10 s apart for the first 20 min, 20 s for 40 min, ...). A stack is a
// leak suspect when it grew over the recent half of the series, at a steady rate (a straight line fits), by more
// than noise; a cache below its configured size is shown apart (bounded).
const (
	leakPoints   = 120
	leakStep0    = 10 * time.Second
	leakMinKiB   = 64 // a stack gets a series once it holds this much
	leakMinPts   = 6
	leakMinSpan  = 2 * time.Minute
	leakR2       = 0.8
	leakRows     = 8
	leakBounded  = 3
	leakFrames   = 16
	leakSpark    = 40
	leakMinGrowB = 4 << 20
	leakCoarse   = 5    // events/s: a counter that rose slower is too coarse to compare (ranks last)
	leakRDiff    = 0.3  // an uneven counter's changes must follow the bytes' at least this well to rank by them
	leakInStep   = 0.95 // R² of the bytes against an uneven counter: a suspect although the rate over time bent
)

type leakHist struct {
	step     time.Duration
	last     time.Time
	t        []int64            // unix ms per point
	live     map[int][]int32    // KiB per point, by stack id
	counters []map[string]int64 // server counters at each point (nil: none known)
	inst     map[string][]int32 // Performance Schema memory instruments: KiB per point, by event name
	srv      [][3]int64         // server total, its cache part, the cache's configured maximum (-1: unknown)
	srvName  string
	report   *live.LeakReport
}

// leakSample adds a point when one is due (perStack: live bytes by stack id now) and reports the analysis.
func (a *Agg) leakSample(now time.Time, perStack map[int]int64, traced int64) *live.LeakReport {
	h := &a.leaks
	if h.live == nil {
		h.live, h.step = map[int][]int32{}, leakStep0
	}
	if !h.last.IsZero() && now.Sub(h.last) < h.step {
		return h.report
	}
	h.last = now
	n := len(h.t)
	h.t = append(h.t, now.UnixMilli())
	for sid, s := range h.live {
		h.live[sid] = append(s, int32(perStack[sid]>>10))
	}
	for sid, b := range perStack {
		if _, ok := h.live[sid]; !ok && b>>10 >= leakMinKiB {
			s := make([]int32, n+1)
			s[n] = int32(b >> 10)
			h.live[sid] = s
		}
	}
	var c map[string]int64
	srv := [3]int64{-1, -1, -1}
	if p := a.pfs; p != nil && p.Instruments != nil {
		// every instrument holding memory is read, so one missing now holds none; one never seen before held none,
		// except at the first reading (the server's accounting can come a little after the history starts)
		first := h.inst == nil
		if first {
			h.inst = map[string][]int32{}
		}
		for name, v := range h.inst {
			h.inst[name] = append(v, int32(p.Instruments[name]>>10))
		}
		for name, b := range p.Instruments {
			if _, ok := h.inst[name]; !ok {
				v := make([]int32, n+1)
				for i := range v {
					if first || i == n {
						v[i] = int32(b >> 10)
					}
				}
				h.inst[name] = v
			}
		}
	} else {
		for name, v := range h.inst { // no reading this time: carry the last one forward
			h.inst[name] = append(v, v[len(v)-1])
		}
	}
	if p := a.pfs; p != nil {
		c = p.Counters
		if p.Source == "mongodb" {
			srv[0], h.srvName = p.Total, "tcmalloc allocated minus WiredTiger cache (serverStatus)"
			if wt, ok := p.ByArea["WiredTiger cache"]; ok {
				srv[1], srv[2] = wt, p.ByArea["WiredTiger cache, configured maximum"]
			}
		}
	}
	h.counters = append(h.counters, c)
	h.srv = append(h.srv, srv)
	if len(h.t) > leakPoints {
		h.thin()
	}
	h.report = a.leakReport(traced)
	return h.report
}

// thin drops every other point (keeping the newest) and doubles the step.
func (h *leakHist) thin() {
	n := len(h.t)
	keep := func(i int) bool { return (n-1-i)%2 == 0 }
	t := h.t[:0]
	c := h.counters[:0]
	s := h.srv[:0]
	for i := 0; i < n; i++ {
		if keep(i) {
			t, c, s = append(t, h.t[i]), append(c, h.counters[i]), append(s, h.srv[i])
		}
	}
	h.t, h.counters, h.srv = t, c, s
	for _, m := range []map[int][]int32{h.live} {
		for sid, v := range m {
			m[sid] = thinned(v, keep)
		}
	}
	for name, v := range h.inst {
		h.inst[name] = thinned(v, keep)
	}
	h.step *= 2
}

func thinned(v []int32, keep func(int) bool) []int32 {
	w := v[:0]
	for i := range v {
		if keep(i) {
			w = append(w, v[i])
		}
	}
	return w
}

// leakKey is a stack without its allocator frames (model.AllocFrame), root first, joined by NUL: stacks that differ
// only in how the memory was obtained (mem_heap_alloc or mem_heap_dup, a different malloc path) share it.
func leakKey(frames []string) string {
	kept := make([]string, 0, len(frames))
	for _, f := range frames {
		if !model.AllocFrame.MatchString(f) {
			kept = append(kept, f)
		}
	}
	return strings.Join(kept, "\x00")
}

// fit is the least-squares line of y over x: slope and R².
func fit(x, y []float64) (slope, r2 float64) {
	n := float64(len(x))
	if n < 2 {
		return 0, 0
	}
	var sx, sy float64
	for i := range x {
		sx += x[i]
		sy += y[i]
	}
	mx, my := sx/n, sy/n
	var sxx, sxy, syy float64
	for i := range x {
		dx, dy := x[i]-mx, y[i]-my
		sxx += dx * dx
		sxy += dx * dy
		syy += dy * dy
	}
	if sxx == 0 {
		return 0, 0
	}
	slope = sxy / sxx
	if syy == 0 {
		return slope, 1
	}
	return slope, sxy * sxy / (sxx * syy)
}

func corr(x, y []float64) float64 {
	_, r2 := fit(x, y)
	r := math.Sqrt(r2)
	if cov(x, y) < 0 {
		r = -r
	}
	return r
}

func cov(x, y []float64) float64 {
	var mx, my float64
	for i := range x {
		mx += x[i]
		my += y[i]
	}
	mx /= float64(len(x))
	my /= float64(len(y))
	var s float64
	for i := range x {
		s += (x[i] - mx) * (y[i] - my)
	}
	return s
}

// series fits y (bytes, one per point): growth over all of it (since the release, when there was one), rate and R² over its recent half, or over what came
// after a release when one is recent (from is where the fit starts).
func (h *leakHist) series(name string, y []float64, minGrow int64) (s live.LeakSeries, from int) {
	n := len(y)
	from = min(n/2, n-4)
	x := make([]float64, n)
	for i := range x {
		x[i] = float64(h.t[i]-h.t[0]) / 1000
	}
	if i, drop := h.release(y, minGrow); i > from {
		from, s.Drop, s.DropAt = i, drop, h.t[i]
	}
	rate, r2 := fit(x[from:], y[from:])
	s.Name, s.Live, s.Growth, s.Rate, s.R2 = name, int64(y[n-1]), int64(y[n-1]-y[0]), rate, r2
	if s.Drop > 0 {
		s.Growth = int64(y[n-1] - y[from]) // since the release, from its low point
	}
	step := max(1, (n+leakSpark-1)/leakSpark)
	for i := (n - 1) % step; i < n; i += step {
		s.Spark = append(s.Spark, int64(y[i])>>10)
	}
	return s, from
}

// release finds the last sudden drop in y (at least minGrow and a quarter of what was held: memory let go all at
// once, as when a table handle or a connection that held it closes) followed by enough points to judge the regrowth.
// i is the first point after the drop (0: none).
func (h *leakHist) release(y []float64, minGrow int64) (i int, drop int64) {
	n := len(y)
	// highest level held before each point: a release is large next to it too, so a wobble of a few MiB right after
	// a big release (memory/innodb/memory going 6 -> 2 MiB) does not pass for the release
	peak := make([]float64, n)
	for j := 1; j < n; j++ {
		peak[j] = max(peak[j-1], y[j-1])
	}
	for j := n - 1; j > 0; j-- {
		if d := y[j-1] - y[j]; d >= float64(minGrow) && d >= y[j-1]/4 && d >= peak[j]/4 {
			if n-j >= leakMinPts && time.Duration(h.t[n-1]-h.t[j])*time.Millisecond >= leakMinSpan/2 {
				return j, int64(d)
			}
			return 0, 0
		}
	}
	return 0, 0
}

// growing tells a leak suspect: grew since from by more than noise, at a steady rate.
func (h *leakHist) growing(s live.LeakSeries, y []float64, from int, minGrow int64) bool {
	return s.Rate > 0 && s.R2 >= leakR2 && int64(y[len(y)-1]-y[from]) >= minGrow
}

// suspect tells a leak suspect, with its per-event fits: it grew steadily over time, or, when the load changed
// (the rate over time bends with it), it grew in step with a server counter whose rate varied: the bytes follow the
// counter (R² against it ≥ leakInStep) and their changes follow its changes.
func (h *leakHist) suspect(s live.LeakSeries, y []float64, from int, minGrow int64) (ok bool, pe []live.PerEvent, note string) {
	if h.growing(s, y, from, minGrow) {
		return true, h.perEvent(y, from), ""
	}
	if s.Rate <= 0 || int64(y[len(y)-1]-y[from]) < minGrow {
		return false, nil, ""
	}
	pe = h.perEvent(y, from)
	if len(pe) == 0 || pe[0].Steady || pe[0].RDiff < leakRDiff || pe[0].R*pe[0].R < leakInStep {
		return false, nil, ""
	}
	return true, pe, fmt.Sprintf("grows in step with %s (R² %.2f against it) while its rate over time changed with the load", pe[0].Counter, pe[0].R*pe[0].R)
}

func joinNotes(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "; " + b
}

// releaseNote says what a release before the regrowth means.
func releaseNote(s live.LeakSeries) string {
	if s.Drop == 0 {
		return ""
	}
	// the UI puts the release's size and time (Drop, DropAt) in front, in the viewer's time zone
	return "growing again since, fitted from there: held by something long-lived (an open table handle, a connection, " +
		"a session) and freed only when that closes; it grows without bound while it stays open"
}

func (a *Agg) leakReport(traced int64) *live.LeakReport {
	h := &a.leaks
	n := len(h.t)
	minGrow := max(int64(leakMinGrowB), traced/200)
	r := &live.LeakReport{Since: h.t[0], Points: n, StepS: int(h.step / time.Second), MinGrow: minGrow, Stacks: []live.LeakRow{}, Areas: []live.LeakRow{}}
	if span := time.Duration(h.t[n-1]-h.t[0]) * time.Millisecond; n < leakMinPts || span < leakMinSpan {
		r.Note = fmt.Sprintf("collecting: the first verdict comes after %s of history (now %s)", leakMinSpan, span.Round(time.Second))
		return r
	}
	// the server's own total outside its cache: corroborates (or not) growth found in the samples
	if h.srv[n-1][0] >= 0 && h.srv[n-1][1] >= 0 {
		y := make([]float64, n)
		for i, s := range h.srv {
			y[i] = float64(s[0] - max(0, s[1]))
		}
		s, _ := h.series(h.srvName, y, minGrow)
		r.Server = &s
	}
	cb := cacheInfo{}
	if h.srv[n-1][2] > 0 {
		cb.wt, cb.max = h.srv[n-1][1], h.srv[n-1][2]
	}
	// cumulative allocated / freed per stack, and ages
	var alloc, free map[int]int64
	alloc, free = map[int]int64{}, map[int]int64{}
	for k, e := range a.entries {
		if k.kind == model.KindHeap {
			alloc[k.sid] += e.allocCum
			free[k.sid] += e.freeCum
		}
	}
	areaY := map[string][]float64{}
	areaSub := map[string]string{}
	// growing stacks, grouped: one leak often shows as a few stacks that differ only in allocator frames, or by a
	// helper the code calls for part of the memory (multi_value_data::copy duplicates the values with mem_heap_dup
	// and allocates their array through multi_value_data::alloc). Each group is one row.
	type group struct {
		key     string
		sids    []int
		y       []float64
		suspect bool // a member is a suspect on its own (the others only grew)
	}
	groups := map[string]*group{}
	for sid, v := range h.live {
		si := a.stacks[sid]
		y := make([]float64, n)
		for i, kib := range v {
			y[i] = float64(int64(kib) << 10)
		}
		ay := areaY[si.area]
		if ay == nil {
			ay = make([]float64, n)
			areaY[si.area], areaSub[si.area] = ay, si.subsys
		}
		for i := range y {
			ay[i] += y[i]
		}
		// suspects, and stacks that grew as much without being steady on their own (a helper's share of a leak
		// can wobble more than the leak): those count only with a suspect, or summed with others
		s, from := h.series("", y, minGrow)
		ok := h.growing(s, y, from, minGrow)
		if !ok {
			if ok, _, _ = h.suspect(s, y, from, minGrow); !ok && (s.Rate <= 0 || int64(y[n-1]-y[from]) < minGrow) {
				continue
			}
		}
		k := leakKey(si.frames)
		g := groups[k]
		if g == nil {
			g = &group{key: k, y: make([]float64, n)}
			groups[k] = g
		}
		g.sids = append(g.sids, sid)
		g.suspect = g.suspect || ok
		for i := range y {
			g.y[i] += y[i]
		}
	}
	// a group one frame deeper than another (its caller's own stack) joins it, deepest first
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if di, dj := strings.Count(keys[i], "\x00"), strings.Count(keys[j], "\x00"); di != dj {
			return di > dj
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		i := strings.LastIndex(k, "\x00")
		if i < 0 {
			continue
		}
		// a suspect does not join a parent that only grew: the parent may be a generic caller
		if p, g := groups[k[:i]], groups[k]; p != nil && (p.suspect || !g.suspect) {
			p.suspect = p.suspect || g.suspect
			p.sids = append(p.sids, g.sids...)
			for j := range p.y {
				p.y[j] += g.y[j]
			}
			delete(groups, k)
		}
	}
	var rows, bounded []live.LeakRow
	for _, k := range keys {
		g := groups[k]
		if g == nil {
			continue
		}
		y := g.y
		s, from := h.series("", y, minGrow)
		ok, pe, inStep := h.suspect(s, y, from, minGrow)
		if !ok {
			continue
		}
		// shown: the group's own stack (not a deeper one folded in) that holds the most
		rep, repLive := g.sids[0], int64(-1)
		var al, fr int64
		var ages []int64
		for _, sid := range g.sids {
			if v := h.live[sid]; leakKey(a.stacks[sid].frames) == g.key && int64(v[n-1]) > repLive {
				rep, repLive = sid, int64(v[n-1])
			}
			al, fr = al+alloc[sid], fr+free[sid]
			if ag, ok := a.ages[sid]; ok {
				if ages == nil {
					ages = make([]int64, len(ag))
				}
				for i := range ag {
					ages[i] += ag[i]
				}
			}
		}
		si := a.stacks[rep]
		frames := si.frames
		if len(frames) > leakFrames {
			frames = frames[len(frames)-leakFrames:]
		}
		row := live.LeakRow{Stack: frames, Subsystem: si.subsys, Area: si.area, LeakSeries: s, State: "growing", Note: joinNotes(releaseNote(s), inStep), Ages: ages}
		if len(g.sids) > 1 {
			row.Merged = len(g.sids)
		}
		if al > 0 {
			row.Freed = float64(fr) / float64(al)
		}
		if note := cb.boundedBy(si.frames, si.subsys, si.area); note != "" {
			row.State, row.Note = "bounded", note
			bounded = append(bounded, row)
			continue
		}
		row.PerEvent = pe
		rows = append(rows, row)
	}
	byRate := func(l []live.LeakRow) {
		sort.Slice(l, func(i, j int) bool { return l[i].Rate > l[j].Rate })
	}
	byRate(rows)
	byRate(bounded)
	r.Stacks = append(append(r.Stacks, rows[:min(len(rows), leakRows)]...), bounded[:min(len(bounded), leakBounded)]...)
	var arows, abounded []live.LeakRow
	for area, y := range areaY {
		s, from := h.series("", y, minGrow)
		ok, pe, inStep := h.suspect(s, y, from, minGrow)
		if !ok {
			continue
		}
		row := live.LeakRow{Subsystem: areaSub[area], Area: area, LeakSeries: s, State: "growing", Note: joinNotes(releaseNote(s), inStep)}
		if note := cb.boundedBy(nil, areaSub[area], area); note != "" {
			row.State, row.Note = "bounded", note
			abounded = append(abounded, row)
			continue
		}
		row.PerEvent = pe
		arows = append(arows, row)
	}
	byRate(arows)
	byRate(abounded)
	r.Areas = append(append(r.Areas, arows...), abounded...)
	// the server's own accounting per instrument (Performance Schema): an independent check of the samples, by the
	// instrument the server's code allocates under (memory/innodb/memory: InnoDB's mem_heap_* heaps)
	var prows []live.LeakRow
	for name, v := range h.inst {
		y := make([]float64, n)
		for i, kib := range v {
			y[i] = float64(int64(kib) << 10)
		}
		s, from := h.series(name, y, minGrow)
		ok, pe, inStep := h.suspect(s, y, from, minGrow)
		if !ok {
			continue
		}
		prows = append(prows, live.LeakRow{Area: "Performance Schema", LeakSeries: s, State: "growing", Note: joinNotes(releaseNote(s), inStep), PerEvent: pe})
	}
	byRate(prows)
	r.PFS = prows[:min(len(prows), leakRows)]
	return r
}

// cacheInfo is MongoDB's WiredTiger cache as serverStatus reports it (max 0: unknown).
type cacheInfo struct{ wt, max int64 }

// cacheFrame matches the frames of WiredTiger's cache content: pages read in or created, their updates and inserts
// (what "bytes currently in the cache" counts). Such memory is bounded by the cache's configured size, whichever
// stack (a checkpoint, eviction, a query) brought it in.
var cacheFrame = regexp.MustCompile(`^(__wt_page_alloc|__wt_page_in_func|__wti_page_inmem|__wt_page_inmem|__wt_blkcache_read|__wt_bm_read|__wti_block_read_off|__wt_block_read_off|__wt_update_alloc|__wt_upd_alloc|__wt_row_insert_alloc|__wt_insert_serial|__wt_row_modify|__wt_col_modify|__wt_page_modify_init|__split_|__wt_split_|__rec_split)`)

// boundedBy says why growth is a cache filling up rather than a leak ("" when it is not): InnoDB's buffer pool
// (innodb_buffer_pool_size), WiredTiger's cache content (its configured maximum). Other WiredTiger memory is judged
// like any other.
func (c cacheInfo) boundedBy(stack []string, subsys, area string) string {
	if area == "InnoDB · buffer pool" {
		return "InnoDB buffer pool: bounded by innodb_buffer_pool_size"
	}
	if subsys != "WiredTiger" {
		return ""
	}
	in := strings.HasPrefix(area, "WiredTiger · cache")
	for _, f := range stack {
		in = in || cacheFrame.MatchString(f)
	}
	if !in {
		return ""
	}
	switch {
	case c.max <= 0:
		return "WiredTiger cache content: bounded by the configured cache size"
	case c.wt >= c.max*95/100:
		return fmt.Sprintf("WiredTiger cache content; the cache is full (%s of %s): its pages move between stacks, the total does not grow", mib(c.wt), mib(c.max))
	}
	return fmt.Sprintf("WiredTiger cache content: the cache holds %s of its %s maximum and stops there", mib(c.wt), mib(c.max))
}

func mib(b int64) string { return fmt.Sprintf("%.0f MiB", float64(b)/(1<<20)) }

// perEvent compares y with each server counter: bytes kept per event, and how well they follow each other. Best
// first: when a counter's rate varied, by the correlation of the changes; counters that rose evenly come after.
// Points before from (a release) are left out.
func (h *leakHist) perEvent(y []float64, from int) []live.PerEvent {
	n := len(y)
	last := h.counters[n-1]
	var out []live.PerEvent
	var score []float64
	for name := range last {
		var xs, ys []float64
		var t0, t1 int64
		for i := from; i < n; i++ {
			if v, ok := h.counters[i][name]; ok {
				if xs == nil {
					t0 = h.t[i]
				}
				xs, ys, t1 = append(xs, float64(v)), append(ys, y[i]), h.t[i]
			}
		}
		if len(xs) < leakMinPts || xs[len(xs)-1]-xs[0] < 10 {
			continue
		}
		slope, _ := fit(xs, ys)
		rl := corr(xs, ys)
		if slope <= 0 || rl < 0.9 {
			continue
		}
		dx, dy := make([]float64, len(xs)-1), make([]float64, len(xs)-1)
		var mean, sd float64
		for i := range dx {
			dx[i], dy[i] = xs[i+1]-xs[i], ys[i+1]-ys[i]
			mean += dx[i]
		}
		mean /= float64(len(dx))
		for _, d := range dx {
			sd += (d - mean) * (d - mean)
		}
		sd = math.Sqrt(sd / float64(len(dx)))
		// A counter that rose by only a few a second (mhp's own polls open connections and temporary tables) fits a
		// straight line by counting noise alone, and its changes say nothing: it is shown, but ranks after the others.
		// A counter is uneven only when it varied beyond counting noise (2 sqrt(mean) per point) and by 20 %; then
		// it goes first when its changes follow the bytes'. Steady ones come after.
		coarse := t1 <= t0 || (xs[len(xs)-1]-xs[0])/(float64(t1-t0)/1000) < leakCoarse
		pe := live.PerEvent{Counter: name, Bytes: slope, R: rl, RDiff: corr(dx, dy), Steady: coarse || sd/mean < 0.2 || sd <= 2*math.Sqrt(mean)}
		sc := pe.RDiff
		switch {
		case coarse:
			sc = rl - 3
		case pe.Steady || pe.RDiff < leakRDiff:
			sc = rl - 1.5
		case strings.HasPrefix(name, "Bytes_"):
			sc -= 0.03 // bytes, not events: on a tie (one statement, so many bytes) the events go first
		}
		out, score = append(out, pe), append(score, sc)
	}
	idx := make([]int, len(out))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(i, j int) bool {
		if score[idx[i]] != score[idx[j]] {
			return score[idx[i]] > score[idx[j]]
		}
		return out[idx[i]].Counter < out[idx[j]].Counter
	})
	// counters that moved together (one request per connection, say) fit equally: one entry, names joined by " = "
	var best []live.PerEvent
next:
	for _, i := range idx {
		p := out[i]
		for j := range best {
			b := &best[j]
			if math.Abs(p.Bytes/b.Bytes-1) < 0.02 && math.Abs(p.R-b.R) < 0.002 && math.Abs(p.RDiff-b.RDiff) < 0.02 {
				b.Counter += " = " + p.Counter
				continue next
			}
		}
		// when the load varied and one counter's changes follow the bytes', only those that follow about as well
		// are worth showing: the steady and unrelated ones say nothing more (mhp's own polls make some tick)
		if len(best) < 3 && (len(best) == 0 || score[idx[0]] < leakRDiff || score[i] >= max(leakRDiff, score[idx[0]]-0.25)) {
			best = append(best, p)
		}
	}
	return best
}

// ageKey interns an age report's stacks like Ingest does.
func (a *Agg) setAges(ages []model.StackAge) {
	m := make(map[int][len(model.AgeBuckets) + 1]int64, len(ages))
	for _, s := range ages {
		sid := a.sid(s.Stack)
		b := m[sid]
		for i := range b {
			b[i] += s.Bytes[i]
		}
		m[sid] = b
	}
	a.ages = m
}

// sid interns a root-first stack.
func (a *Agg) sid(stack []string) int {
	key := strings.Join(stack, "\x00")
	sid, ok := a.stackIDs[key]
	if !ok {
		sid = len(a.stacks)
		a.stackIDs[key] = sid
		sub := a.cls.Subsystem(stack)
		a.stacks = append(a.stacks, stackInfo{frames: stack, subsys: sub, area: a.cls.Full(stack, sub)})
	}
	return sid
}
