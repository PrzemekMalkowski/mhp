package tcsample

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/sym"
	"github.com/PrzemekMalkowski/mhp/internal/track"
)

// target lays out tcmalloc's sample recorder the way MongoDB 8.0 / 8.3's tcmalloc does (Layout2024), under the same
// symbol names, with samples whose stacks point into its own code. On "next" it frees some, reuses one in place
// and adds new ones at the head of the list, as tcmalloc does.
const target = `
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct st { int64_t handle; void *proxy; uintptr_t req, align; _Bool sr; uintptr_t alloc; uint8_t hint; _Bool cold;
	uintptr_t depth; void *stack[64]; size_t weight; int64_t t_hi; uint32_t t_lo; void *span; int guarded; };
struct sa { uint32_t lock; struct sa *next, *dead; struct st s; };
_Static_assert(sizeof(struct sa) == 640, "SampledAllocation");
struct rec { struct sa *all; struct sa grave; void *dispose; void *alloc; };
struct rec recorder __asm__("_ZN8tcmalloc17tcmalloc_internal6Static28sampled_allocation_recorder_E");
long rate __asm__("_ZN8tcmalloc17tcmalloc_internal10Parameters22profile_sampling_rate_E") = 262144;
static int64_t handles;
int main(void);
__attribute__((noinline)) void wt_page_alloc(void) { __asm__ volatile(""); }
__attribute__((noinline)) void query_stage(void) { __asm__ volatile(""); }
static struct sa *add(void *fn, uintptr_t req, uintptr_t alloc) {
	struct sa *s = calloc(1, sizeof *s);
	s->s.handle = ++handles; s->s.req = req; s->s.alloc = alloc; s->s.weight = 262144; s->s.depth = 3;
	s->s.stack[0] = (char *)add + 1; s->s.stack[1] = (char *)fn + 1; s->s.stack[2] = (char *)main + 1;
	s->s.t_hi = 1795791052;
	s->next = recorder.all; recorder.all = s;
	return s;
}
int main(void) {
	struct sa *v[10];
	for (int i = 0; i < 10; i++) v[i] = add(i < 6 ? (void *)wt_page_alloc : (void *)query_stage, 1000, 1024);
	printf("ready\n"); fflush(stdout);
	char l[64];
	if (!fgets(l, sizeof l, stdin)) return 0;
	for (int i = 0; i < 3; i++) v[i]->dead = &recorder.grave;           /* freed */
	v[1]->dead = 0; v[1]->s.handle = ++handles; v[1]->s.req = 5000; v[1]->s.alloc = 5120; /* reused in place */
	add((void *)query_stage, 100000, 106496);
	add((void *)wt_page_alloc, 1000, 1024);
	printf("next\n"); fflush(stdout);
	fgets(l, sizeof l, stdin);
	return 0;
}
`

func TestSamples(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "t.c")
	os.WriteFile(src, []byte(target), 0o644)
	bin := filepath.Join(dir, "t")
	if out, err := exec.Command(cc, "-O0", "-fPIE", "-pie", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	cmd := exec.Command(bin)
	in, _ := cmd.StdinPipe()
	outp, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	rd := bufio.NewReader(outp)
	if l, _ := rd.ReadString('\n'); strings.TrimSpace(l) != "ready" {
		t.Fatalf("target said %q", l)
	}
	pid := cmd.Process.Pid
	tg, err := Find(pid)
	if err != nil {
		t.Fatal(err)
	}
	if r := tg.SamplingRate(); r != 262144 {
		t.Errorf("sampling rate %d", r)
	}
	s := &Source{T: tg, Sym: sym.New(pid)}
	sum := func(acc track.Acc) (alloc, free int64, by map[string]int64) {
		by = map[string]int64{}
		for _, d := range acc.Deltas() {
			alloc += d.Alloc
			free += d.Free
			by[d.Stack[len(d.Stack)-2]] += d.Alloc - d.Free // the frame above the "allocator"
		}
		return
	}
	acc, err := s.Pass()
	if err != nil {
		t.Fatal(err)
	}
	w := func(a, r float64) int64 { return int64(262144*a/(r+1) + .5) }
	one := w(1024, 1000) // weight * allocated / (requested + 1)
	a, f, by := sum(acc)
	if a != 10*one || f != 0 || by["wt_page_alloc"] != 6*one || by["query_stage"] != 4*one {
		t.Errorf("first pass: alloc %d free %d %v; want %d, 0, wt_page_alloc %d, query_stage %d", a, f, by, 10*one, 6*one, 4*one)
	}
	if acc, _ = s.Pass(); len(acc) != 0 {
		t.Errorf("nothing changed, yet %d deltas", len(acc))
	}
	in.Write([]byte("next\n"))
	if l, _ := rd.ReadString('\n'); strings.TrimSpace(l) != "next" {
		t.Fatalf("target said %q", l)
	}
	acc, _ = s.Pass()
	a, f, by = sum(acc)
	reused := w(5120, 5000)
	big := w(106496, 100000)
	if f != 3*one || a != reused+big+one {
		t.Errorf("second pass: alloc %d free %d; want %d, %d", a, f, reused+big+one, 3*one)
	}
	if s.tr.Live() != 10 {
		t.Errorf("%d live samples, want 10", s.tr.Live())
	}
	t.Logf("by frame: %v", by)
}

func TestBackoff(t *testing.T) {
	for _, c := range []struct{ every, read, want time.Duration }{
		{time.Second, 0, time.Second},
		{time.Second, 400 * time.Microsecond, time.Second},
		{time.Second, 100 * time.Millisecond, 5 * time.Second},
		{time.Second, 1200 * time.Millisecond, 10 * time.Second}, // capped: never a minute blind
	} {
		if got := backoff(c.every, c.read); got != c.want {
			t.Errorf("backoff(%v, %v) = %v, want %v", c.every, c.read, got, c.want)
		}
	}
}
