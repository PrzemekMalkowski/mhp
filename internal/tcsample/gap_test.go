package tcsample

import (
	"testing"

	"github.com/PrzemekMalkowski/mhp/internal/track"
)

func TestGap(t *testing.T) {
	tr := track.New(0, nil)
	g := &Gap{Subsys: "WiredTiger"}
	held := func() (int64, int64) { w, o, _ := g.Now(); return w, o }
	step := func(alloc, wt int64) {
		g.Update(alloc, wt)
		g.deltas(tr)
	}
	step(1000, 300) // nothing sampled yet: all of it is a gap
	if w, o := held(); w != 300 || o != 700 {
		t.Fatalf("first reading: %d %d", w, o)
	}
	step(900, 300) // one lower reading: not believed yet
	if w, o := held(); w != 300 || o != 700 {
		t.Fatalf("one low reading moved it: %d %d", w, o)
	}
	step(900, 300) // two: believed
	if w, o := held(); w != 300 || o != 600 {
		t.Fatalf("two low readings: %d %d", w, o)
	}
	step(2000, 300) // a spike up, then back: only the range of the last two readings counts
	step(900, 300)
	if w, o := held(); w != 300 || o != 600 {
		t.Fatalf("after a spike: %d %d", w, o)
	}
	if d := g.deltas(tr); d != nil {
		t.Errorf("no new reading, yet %v", d)
	}
}
