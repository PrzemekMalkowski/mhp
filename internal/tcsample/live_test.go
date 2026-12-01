package tcsample

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/PrzemekMalkowski/mhp/internal/sym"
)

// TestLive dumps the live samples of a running process (MHP_TC_PID) by stack: a manual check, skipped otherwise.
func TestLive(t *testing.T) {
	pid, _ := strconv.Atoi(os.Getenv("MHP_TC_PID"))
	if pid == 0 {
		t.Skip("MHP_TC_PID not set")
	}
	tg, err := Find(pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rate %d", tg.SamplingRate())
	s := &Source{T: tg, Sym: sym.New(pid)}
	acc, err := s.Pass()
	if err != nil {
		t.Fatal(err)
	}
	ds := acc.Deltas()
	sort.Slice(ds, func(i, j int) bool { return ds[i].Alloc > ds[j].Alloc })
	var tot int64
	for _, d := range ds {
		tot += d.Alloc
	}
	t.Logf("%d stacks, %.1f MiB, %d samples; first pass %v", len(ds), float64(tot)/(1<<20), s.sampled, s.lastPass)
	s.Pass()
	t.Logf("second pass (%d samples in the list): %v", len(s.order), s.lastPass)
	n, _ := strconv.Atoi(os.Getenv("MHP_TC_TOP"))
	for i, d := range ds {
		if i >= max(n, 15) {
			break
		}
		fr := d.Stack
		if len(fr) > 14 {
			fr = fr[len(fr)-14:]
		}
		t.Logf("%.2f MiB  %s", float64(d.Alloc)/(1<<20), strings.Join(fr, " ; "))
	}
}
