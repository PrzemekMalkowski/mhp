package heapscan

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// target lays out blocks the way MySQL's allocators do (my_malloc, InnoDB's ut:: plain, aligned and page
// allocations), plus plain mallocs; on "free" it frees some of each.
const target = `
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/mman.h>
struct myh { uint32_t key, magic; uint64_t size; void *owner; };
struct ibh { void *owner; uint64_t datalen; uint32_t key; };
static void *my_malloc(uint32_t key, size_t size) {
	struct myh *h = malloc(size + 32); h->key = key; h->magic = 1234; h->size = size; h->owner = (void *)0x1234; return h; }
static void *ib_malloc(uint32_t key, size_t size) {
	uint8_t *m = malloc(size + 32); struct ibh *h = (void *)m; h->owner = 0; h->datalen = size + 32; h->key = key;
	*(uint32_t *)(m + 28) = 32; return m; }
static void *ib_aligned(uint32_t key, size_t size, size_t A) {
	uint8_t *m = malloc(size + A + A); uintptr_t p = ((uintptr_t)m + 1 + A - 1) & ~(uintptr_t)(A - 1);
	struct ibh *h = (void *)p; h->owner = 0; h->datalen = size + A + (p - (uintptr_t)m); h->key = key;
	*(uint32_t *)(p + A - 4) = A; return m; }
static void *ib_pages(uint32_t key, size_t size) {
	size_t total = (size + 4096 + 4095) & ~4095UL;
	uint8_t *m = mmap(0, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct ibh *h = (void *)m; h->owner = 0; h->datalen = total; h->key = key; *(uint32_t *)(m + 4092) = 4096; return m; }
static void *my[1000], *big[4], *ib[500], *al[300], *pg[3], *pl[3000];
static void *thr(void *x) { /* a second arena */
	for (int i = 0; i < 300; i++) al[i] = ib_aligned(10, 200 + i, 64);
	return 0; }
int main(void) {
	for (int i = 0; i < 1000; i++) my[i] = my_malloc(7, 100);
	for (int i = 0; i < 4; i++) big[i] = my_malloc(8, 300000);
	for (int i = 0; i < 500; i++) ib[i] = ib_malloc(9, 1000);
	pthread_t t; pthread_create(&t, 0, thr, 0); pthread_join(t, 0);
	for (int i = 0; i < 3; i++) pg[i] = ib_pages(11, 1 << 20);
	for (int i = 0; i < 3000; i++) { pl[i] = malloc(50); memset(pl[i], 0x5a, 50); }
	for (int i = 0; i < 3000; i += 300) free(pl[i]); /* thread cache */
	printf("ready\n"); fflush(stdout);
	char l[64];
	if (!fgets(l, sizeof l, stdin)) return 0;
	for (int i = 0; i < 1000; i += 2) { ((struct myh *)my[i])->magic = 0xDEAD; free(my[i]); }
	free(big[0]); munmap(pg[0], (1 << 20) + 4096);
	for (int i = 0; i < 250; i++) free(ib[i]);
	for (int i = 1; i < 3000; i += 2) free(pl[i]);
	printf("freed\n"); fflush(stdout);
	fgets(l, sizeof l, stdin);
	return 0;
}
`

func TestScan(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "t.c")
	os.WriteFile(src, []byte(target), 0o644)
	bin := filepath.Join(dir, "t")
	if out, err := exec.Command(cc, "-O0", "-pthread", "-o", bin, src).CombinedOutput(); err != nil {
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
	snap, err := Scan(cmd.Process.Pid, Options{Rate: 256 << 20, MaxBlocks: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	st := snap.Stats
	t.Logf("%+v", st)
	by := map[uint16]int64{}
	n := map[uint16]int{}
	plain := 0
	for _, b := range snap.blocks {
		if b.kind == Plain {
			if b.size == 64 { // malloc(50)
				plain++
			}
			continue
		}
		by[b.key] += b.bytes()
		n[b.key]++
	}
	want := map[uint16]struct {
		n     int
		bytes int64
	}{
		7:  {1000, 1000 * 132},
		8:  {4, 4 * 300032},
		9:  {500, 500 * 1032},
		11: {3, 3 * (1<<20 + 4096)},
	}
	for k, w := range want {
		if n[k] != w.n || by[k] != w.bytes {
			t.Errorf("key %d: %d blocks, %d bytes; want %d, %d", k, n[k], by[k], w.n, w.bytes)
		}
	}
	if n[10] != 300 { // aligned: datalen depends on where malloc put each block
		t.Errorf("key 10 (aligned): %d blocks, want 300", n[10])
	}
	if plain != 2990 {
		t.Errorf("plain malloc(50) blocks: %d, want 2990 (3000 less the 10 in the thread cache)", plain)
	}
	if st.NotWalked != 0 || len(st.Problems) > 0 {
		t.Errorf("not walked %d, problems %v", st.NotWalked, st.Problems)
	}

	// frees are found by checking again
	in.Write([]byte("free\n"))
	if l, _ := rd.ReadString('\n'); strings.TrimSpace(l) != "freed" {
		t.Fatalf("target said %q", l)
	}
	src2 := &Source{Snap: snap, Rate: 256 << 20}
	freed, err := src2.check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	fk := map[uint16]int{}
	fplain := 0
	for _, b := range freed {
		if b.kind == Plain && b.size == 64 {
			fplain++
		}
		fk[b.key]++
	}
	t.Logf("freed: %v, plain %d", fk, fplain)
	if fk[7] != 500 || fk[8] != 1 || fk[11] != 1 || fk[9] != 250 {
		t.Errorf("freed by key: %v; want 7:500 8:1 9:250 11:1", fk)
	}
	// plain blocks: those that went to a thread cache (7 per size) or to a bin with a free neighbour are seen; the
	// rest of a run of frees is merged into free chunks whose next chunk's in-use bit is clear
	if fplain < 1400 {
		t.Errorf("plain blocks found freed: %d of 1495", fplain)
	}
	time.Sleep(10 * time.Millisecond)
	in.Write([]byte("exit\n"))
}
