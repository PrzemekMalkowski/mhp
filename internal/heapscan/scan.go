// Package heapscan finds the memory a running mysqld allocated before mhp attached to it (watch -inject), so the
// views do not start from zero. It walks glibc malloc's heaps from outside, through /proc/PID/mem, and reads the
// header MySQL's own allocators put in front of each block: my_malloc's {key, magic 1234, size, owner}, InnoDB's
// ut:: allocators' {owner, length, key} (plain, aligned, and page allocations such as the buffer pool chunks). The
// key is the block's Performance Schema memory instrument, so most of the server's memory is labelled by the
// server itself; blocks without a header (plain new / malloc, libraries) count by size only. No call stacks:
// those exist only for memory allocated after attach.
//
// The walk never stops the target and takes no malloc lock: it reads a moving heap, page by page (each read holds
// the target's mmap lock for one page), at low CPU priority and a bounded rate, and never reads a swapped-out page
// (which would swap it in). A block freed while it is read can be counted wrongly; nothing is written to the target.
package heapscan

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Block kinds.
const (
	Plain       uint8 = iota // no recognised header
	MyMalloc                 // mysys my_malloc
	Innodb                   // InnoDB ut::malloc_withkey & co (Alloc_pfs)
	InnodbAlign              // InnoDB ut::aligned_alloc_withkey (Aligned_alloc_pfs): the header after a gap
	InnodbPages              // InnoDB page allocator (ut::malloc_page / large_page: buffer pool chunks): own mapping
)

// where a block lives
const (
	inHeap  uint8 = iota // a chunk of an arena (main heap or a sub-heap)
	inMmap               // a chunk of its own mapping (IS_MMAPPED)
	inPages              // an InnoDB page-allocator mapping
)

const (
	psiMagic   = 1234
	psiCntBit  = 1 << 31
	pageSize   = 4096
	maxHdrScan = 4096 // how far into a block an aligned InnoDB header may start
	tcacheMax  = 0x410
	heapMax    = 64 << 20 // glibc HEAP_MAX_SIZE on 64-bit: sub-heaps are aligned to it
)

type block struct {
	chunk uint64 // chunk address (heap, mmapped chunk) or mapping start (pages)
	size  uint64 // chunk size without flags, or mapping length
	fp    uint32 // checksum of the header (0: no header)
	key   uint16
	hdr   uint16 // header offset from the chunk's user pointer (aligned InnoDB blocks)
	slack uint16 // size - counted bytes
	kind  uint8
	where uint8
}

func (b *block) bytes() int64 { return int64(b.size) - int64(b.slack) }

// Options bound what a scan costs the target.
type Options struct {
	Rate      int64 // bytes read per second (0 = unlimited)
	MaxBlocks int   // stop collecting blocks beyond this many (mhp's own memory: 32 bytes each)
	Names     Names // instrument names, to validate keys (nil: any key up to 65535)
}

// DefaultOptions: 1 GiB/s, 16M blocks (512 MiB of mhp memory).
var DefaultOptions = Options{Rate: 1 << 30, MaxBlocks: 16 << 20}

// Stats describes a scan.
type Stats struct {
	Heaps, MmapChunks, PageMaps int
	Blocks                      int
	ByKind                      [5]int64 // bytes by block kind
	Key0                        int64    // bytes with a server header but no instrument (Performance Schema off for it)
	Cached                      int64    // free chunks in glibc's thread caches and fastbins (left out)
	NotWalked                   int64    // heap bytes not walked: swapped out, or the chunk chain broke
	Truncated                   bool     // MaxBlocks reached
	Read                        int64    // bytes read from the target
	Took                        time.Duration
	Problems                    []string
}

// Total is the live bytes the scan found.
func (s *Stats) Total() int64 {
	var t int64
	for _, n := range s.ByKind {
		t += n
	}
	return t
}

// Snapshot is a scan's result.
type Snapshot struct {
	PID        int
	T          time.Time
	blocks     []block         // by address
	tcacheKeys map[uint64]bool // the second word of every chunk in a thread cache (glibc >= 2.34: one random key)
	arenas     []uint64        // malloc_state addresses (fastbins)
	Stats      Stats
}

// Scan walks pid's glibc heaps. It runs on its own thread at the lowest CPU priority.
func Scan(pid int, opt Options) (*Snapshot, error) {
	type res struct {
		s   *Snapshot
		err error
	}
	ch := make(chan res, 1)
	go func() {
		lowPriority()
		s, err := scan(pid, opt)
		ch <- res{s, err}
	}()
	r := <-ch
	return r.s, r.err
}

// lowPriority puts the calling goroutine on its own OS thread at nice 19; the thread ends with the goroutine.
func lowPriority() {
	runtime.LockOSThread()
	unix.Setpriority(unix.PRIO_PROCESS, unix.Gettid(), 19)
}

type vma struct {
	lo, hi uint64
	path   string
}

func readMaps(pid int) ([]vma, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []vma
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 5 || !strings.HasPrefix(fl[1], "rw") {
			continue
		}
		path := ""
		if len(fl) > 5 {
			path = strings.Join(fl[5:], " ")
		}
		if path != "" && path != "[heap]" && !strings.HasPrefix(path, "[anon") && !strings.HasPrefix(path, "/anon_hugepage") {
			continue
		}
		lo, hi, _ := strings.Cut(fl[0], "-")
		var v vma
		v.lo, _ = strconv.ParseUint(lo, 16, 64)
		v.hi, _ = strconv.ParseUint(hi, 16, 64)
		v.path = path
		out = append(out, v)
	}
	return out, sc.Err()
}

type scanner struct {
	pid    int
	opt    Options
	m      *memReader
	snap   *Snapshot
	maxKey uint32
	// plain small chunks' second word: chunks in a thread cache look in use but hold the cache's key there
	small  []smallRef
	tcache []uint64 // chunks that look like a thread's tcache_perthread_struct
	arenas map[uint64]bool
	full   bool
}

type smallRef struct {
	i  int
	w8 uint64
}

func scan(pid int, opt Options) (*Snapshot, error) {
	t0 := time.Now()
	vmas, err := readMaps(pid)
	if err != nil {
		return nil, err
	}
	m, err := openMem(pid, opt.Rate)
	if err != nil {
		return nil, err
	}
	defer m.close()
	s := &scanner{pid: pid, opt: opt, m: m, snap: &Snapshot{PID: pid, T: t0}, arenas: map[uint64]bool{}, maxKey: 1<<16 - 1}
	if len(opt.Names) > 0 {
		s.maxKey = 0
		for k := range opt.Names {
			s.maxKey = max(s.maxKey, k)
		}
	}
	for _, v := range vmas {
		if s.full {
			break
		}
		if v.path == "[heap]" {
			s.mainHeap(v)
			continue
		}
		// sub-heaps start at multiples of 64 MiB; the kernel may have merged one with its neighbours
		from := v.lo
		for a := (v.lo + heapMax - 1) &^ (heapMax - 1); a < v.hi && !s.full; a += heapMax {
			if end, ok := s.subHeap(a, v.hi); ok {
				if a > from {
					s.mappings(vma{from, a, v.path})
				}
				from = end
				a = (end+heapMax-1)&^(heapMax-1) - heapMax
			}
		}
		if from < v.hi && !s.full {
			s.mappings(vma{from, v.hi, v.path})
		}
	}
	s.dropFree()
	sort.Slice(s.snap.blocks, func(i, j int) bool { return s.snap.blocks[i].chunk < s.snap.blocks[j].chunk })
	st := &s.snap.Stats
	st.Blocks = len(s.snap.blocks)
	st.Read = m.read
	st.Took = time.Since(t0)
	return s.snap, nil
}

func (s *scanner) problem(f string, a ...any) {
	if len(s.snap.Stats.Problems) < 20 {
		s.snap.Stats.Problems = append(s.snap.Stats.Problems, fmt.Sprintf(f, a...))
	}
}

// mainHeap walks the main arena: [heap] (brk), chunks from its start (16-byte aligned) to the top chunk at its end.
func (s *scanner) mainHeap(v vma) {
	w := s.m.window(v.lo, v.hi)
	for c := v.lo; c < v.lo+256; c += 16 {
		if s.plausible(w, c, v.hi, false) {
			s.snap.Stats.Heaps++
			s.walk(w, c, v.hi, false)
			return
		}
	}
	s.problem("main heap at %#x: no chunk chain found", v.lo)
	s.snap.Stats.NotWalked += int64(v.hi - v.lo)
}

// subHeap walks a non-main arena's sub-heap at lo (a multiple of 64 MiB, below hi): glibc's heap_info {ar_ptr,
// prev, size, mprotect_size[, pagesize]}, in an arena's first sub-heap its malloc_state, then the chunks. It returns
// where the sub-heap's writable part ends; false when lo holds none.
func (s *scanner) subHeap(lo, hi uint64) (uint64, bool) {
	v := vma{lo: lo, hi: hi}
	w := s.m.window(v.lo, v.hi)
	h := w.get(v.lo, 48)
	if h == nil {
		return 0, false
	}
	ar, size, mprot := le64(h, 0), le64(h, 16), le64(h, 24)
	if ar == 0 || ar%8 != 0 || size < pageSize || size > mprot || mprot > v.hi-v.lo || mprot%pageSize != 0 || mprot > heapMax {
		return 0, false
	}
	end := v.lo + size
	// sizeof(heap_info): 32 before glibc 2.35, 48 since (pagesize); malloc_state follows in an arena's first sub-heap
	for _, hi := range []uint64{48, 32} {
		first := v.lo + hi
		if ar == v.lo+hi {
			first += 2200 // sizeof(struct malloc_state), x86-64 (glibc 2.26 and later)
		}
		first = (first + 15) &^ 15
		for c := first - 64; c <= first+256; c += 16 {
			if c >= v.lo+hi && s.plausible(w, c, end, true) {
				s.snap.Stats.Heaps++
				s.arenas[ar] = true
				s.walk(w, c, end, true)
				return v.lo + mprot, true
			}
		}
	}
	return 0, false
}

// plausible reports whether a chain of chunks starts at c: 64 consecutive sane chunk headers, or a sane chain up to
// end.
func (s *scanner) plausible(w *window, c, end uint64, nonMain bool) bool {
	for i := 0; i < 64; i++ {
		h := w.get(c+8, 8)
		if h == nil {
			return false
		}
		sz := le64(h, 0)
		n := sz &^ 7
		// NON_MAIN_ARENA (4) is set on a non-main arena's chunks in use only, never on the main arena's
		if n < 32 || n%16 != 0 || c+n > end || sz&2 != 0 || !nonMain && sz&4 != 0 {
			return false
		}
		if c+n == end {
			return true
		}
		c += n
	}
	return true
}

// walk follows the chunk chain from c to end (the top chunk ends there) and records every chunk in use.
func (s *scanner) walk(w *window, c, end uint64, nonMain bool) {
	var prev uint64 // the previous chunk, decided when this one's PREV_INUSE bit is read
	var prevSz uint64
	for c < end {
		h := w.get(c+8, 8)
		if h == nil {
			s.snap.Stats.NotWalked += int64(end - c)
			if w.swapped {
				s.problem("heap at %#x: %d MiB not walked (swapped out)", c, (end-c)>>20)
			}
			return
		}
		sz := le64(h, 0)
		n := sz &^ 7
		if n < 32 || n%16 != 0 || c+n > end || sz&2 != 0 {
			s.snap.Stats.NotWalked += int64(end - c)
			if end-c >= 1<<20 { // near the end: the top chunk moved while read
				s.problem("heap at %#x: chunk chain broken (the heap changed while read?), %d MiB not walked", c, (end-c)>>20)
			}
			return
		}
		if prev != 0 && sz&1 != 0 {
			s.chunk(w, prev, prevSz, inHeap)
			if s.full {
				return
			}
		}
		if c+n >= end { // the top chunk
			return
		}
		prev, prevSz = c, n
		c += n
	}
}

// chunk records the in-use chunk at c of size n (user memory at c+16).
func (s *scanner) chunk(w *window, c, n uint64, where uint8) {
	usable := n - 8
	if where == inMmap {
		usable = n - 16
	}
	h := w.get(c+16, int(min(usable, 2*maxHdrScan+32)))
	if h == nil {
		return
	}
	b := block{chunk: c, size: n, kind: Plain, where: where}
	slack := uint64(24) // heap chunks: malloc rounds a request up to 16 bytes, with 8 of the next chunk's header
	if where == inMmap {
		slack = pageSize + 32
	}
	kind, key, counted, hdr, fp := s.label(h, c+16, usable, slack)
	b.kind, b.key, b.hdr, b.fp = kind, uint16(key), uint16(hdr), fp
	if kind == Plain {
		counted = usable
		if where == inHeap && n <= tcacheMax && len(h) >= 16 {
			s.small = append(s.small, smallRef{len(s.snap.blocks), le64(h, 8)})
		}
		if where == inHeap && (n == tcacheStruct || n == tcacheStructOld) {
			s.tcache = append(s.tcache, c+16)
		}
	}
	b.slack = uint16(n - counted)
	s.add(b)
}

func (s *scanner) add(b block) {
	if len(s.snap.blocks) >= s.opt.MaxBlocks && s.opt.MaxBlocks > 0 {
		s.full, s.snap.Stats.Truncated = true, true
		return
	}
	s.snap.blocks = append(s.snap.blocks, b)
	s.snap.Stats.ByKind[b.kind] += b.bytes()
	if b.key == 0 && b.kind != Plain {
		s.snap.Stats.Key0 += b.bytes()
	}
}

// label reads a block's server header from its first bytes h: user pointer base, usable bytes in all, at most
// slack bytes more than were asked for. It returns the kind, the instrument key, the bytes the server asked for,
// where the header starts and its checksum; Plain when there is none. The sizes must match exactly what the
// allocators ask malloc for, which keeps random data inside plain blocks from passing for a header.
func (s *scanner) label(h []byte, base, usable, slack uint64) (kind uint8, key uint32, counted uint64, hdr int, fp uint32) {
	if len(h) < 32 {
		return Plain, 0, 0, 0, 0
	}
	fits := func(need uint64) bool { return need <= usable && usable-need < slack }
	// my_malloc: {u32 key, u32 magic, u64 size, PSI_thread *owner}, the data 32 bytes in; malloc(size + 32)
	if le32(h, 4) == psiMagic {
		if sz, k := le64(h, 8), le32(h, 0)&^psiCntBit; fits(sz+32) && k <= s.maxKey {
			return MyMalloc, k, sz + 32, 0, crc32.ChecksumIEEE(h[:24])
		}
	}
	// InnoDB: {owner, u64 datalen, u32 key} at P', the data at P' + off, u32 off just before it.
	// Alloc_pfs: P' = base, off = 32, malloc(datalen).
	if le32(h, 28) == 32 {
		if dl, k := le64(h, 8), le32(h, 16)&^psiCntBit; dl >= 32 && fits(dl) && k <= s.maxKey {
			return Innodb, k, dl, 0, crc32.ChecksumIEEE(h[:24])
		}
	}
	// Aligned_alloc_pfs, alignment A = off: malloc(size + off + A); P' = the first A-aligned address after base
	// (std::align from base + 1: 1 to A bytes on); datalen = size + off + (P' - base).
	for off := uint64(32); off <= maxHdrScan; off <<= 1 {
		q := off - base%off
		if q+off > uint64(len(h)) {
			break
		}
		if uint64(le32(h, int(q+off-4))) != off {
			continue
		}
		dl, k := le64(h, int(q)+8), le32(h, int(q)+16)&^psiCntBit
		if k <= s.maxKey && dl >= off+q && fits(dl-q+off) {
			return InnodbAlign, k, dl, int(q), crc32.ChecksumIEEE(h[q : q+24])
		}
	}
	return Plain, 0, 0, 0, 0
}

// mappings looks through an anonymous mapping for blocks with their own mapping: InnoDB page allocations (buffer
// pool chunks: the PFS header in the first page, its data offset 4096 at its end) and glibc mmapped chunks. The
// kernel merges neighbouring mappings into one, so it steps from one to the next; past anything unknown it probes
// page by page (resident pages only), accepting only blocks with a server header.
func (s *scanner) mappings(v vma) {
	w := s.m.window(v.lo, v.hi)
	pos, strict := v.lo, false
	var present []bool
	for pos+pageSize <= v.hi && !s.full {
		if strict {
			if present == nil {
				present = s.m.present(v.lo, v.hi)
			}
			if i := (pos - v.lo) / pageSize; int(i) < len(present) && !present[i] {
				pos += pageSize
				continue
			}
		}
		h := w.get(pos, pageSize)
		if h == nil {
			pos += pageSize
			strict = true
			continue
		}
		// InnoDB page allocator
		if dl := le64(h, 8); le32(h, pageSize-4) == pageSize && dl > pageSize && dl%pageSize == 0 && dl <= v.hi-pos {
			k := le32(h, 16) &^ psiCntBit
			if k <= s.maxKey {
				s.snap.Stats.PageMaps++
				s.add(block{chunk: pos, size: dl, key: uint16(k), kind: InnodbPages, where: inPages, fp: crc32.ChecksumIEEE(h[:24])})
				pos += dl
				continue
			}
		}
		// glibc mmapped chunk: {prev_size = gap before it (aligned allocations), size | IS_MMAPPED}
		if pre := le64(h, 0); pre%16 == 0 && pre+48 <= pageSize {
			sz := le64(h, int(pre)+8)
			n := sz &^ 7
			if sz&2 != 0 && (pre+n)%pageSize == 0 && n > pageSize && pre+n <= v.hi-pos {
				before := len(s.snap.blocks)
				if strict {
					hh := w.get(pos+pre+16, int(min(n-16, 2*maxHdrScan+32)))
					if hh == nil {
						pos += pageSize
						continue
					}
					if kind, _, _, _, _ := s.label(hh, pos+pre+16, n-16, pageSize+32); kind == Plain {
						pos += pageSize
						continue
					}
				}
				s.chunk(w, pos+pre, n, inMmap)
				if len(s.snap.blocks) > before {
					s.snap.Stats.MmapChunks++
				}
				pos += pre + n
				continue
			}
		}
		pos += pageSize
		strict = true
	}
}

func le64(b []byte, o int) uint64 { return binary.LittleEndian.Uint64(b[o:]) }
func le32(b []byte, o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }

// memReader reads the target's memory at a bounded rate and checks pages for swap first.
type memReader struct {
	f, pm *os.File
	rate  int64
	buf   []byte // readRuns
	t0    time.Time
	read  int64
}

func openMem(pid int, rate int64) (*memReader, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, err
	}
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		f.Close()
		return nil, err
	}
	return &memReader{f: f, pm: pm, rate: rate, t0: time.Now()}, nil
}

func (m *memReader) close() { m.f.Close(); m.pm.Close() }

// throttle sleeps while reading ran ahead of the rate.
func (m *memReader) throttle(n int) {
	m.read += int64(n)
	if m.rate <= 0 {
		return
	}
	want := time.Duration(float64(m.read) / float64(m.rate) * float64(time.Second))
	if d := want - time.Since(m.t0); d > time.Millisecond {
		time.Sleep(d)
	}
}

// pages returns the pagemap entries of [lo, hi).
func (m *memReader) pages(lo, hi uint64) []uint64 {
	n := (hi - lo + pageSize - 1) / pageSize
	b := make([]byte, n*8)
	k, _ := m.pm.ReadAt(b, int64(lo/pageSize*8))
	m.throttle(k)
	out := make([]uint64, k/8)
	for i := range out {
		out[i] = le64(b, i*8)
	}
	return out
}

// swapped reports whether any page of [lo, hi) is swapped out (or unknown).
func (m *memReader) swapped(lo, hi uint64) bool {
	lo &^= pageSize - 1
	e := m.pages(lo, hi)
	if uint64(len(e)) < (hi-lo+pageSize-1)/pageSize {
		return true
	}
	for _, x := range e {
		if x&(1<<62) != 0 {
			return true
		}
	}
	return false
}

// present marks the resident pages of [lo, hi).
func (m *memReader) present(lo, hi uint64) []bool {
	e := m.pages(lo, hi)
	out := make([]bool, len(e))
	for i, x := range e {
		out[i] = x&(1<<63) != 0
	}
	return out
}

// window reads a mapping through a sliding buffer (256 KiB), so a walk reads the chunk headers it needs and skips
// the inside of large chunks.
type window struct {
	m       *memReader
	lo, hi  uint64
	at      uint64
	buf     []byte
	n       int
	swapped bool // the last failed get hit a swapped-out page
}

const winSize = 256 << 10

func (m *memReader) window(lo, hi uint64) *window {
	return &window{m: m, lo: lo, hi: hi, buf: make([]byte, winSize)}
}

// get returns n bytes at a (nil when not readable or swapped out).
func (w *window) get(a uint64, n int) []byte {
	if a < w.lo || a+uint64(n) > w.hi {
		return nil
	}
	if a >= w.at && a+uint64(n) <= w.at+uint64(w.n) {
		return w.buf[a-w.at : a-w.at+uint64(n)]
	}
	at := a &^ (pageSize - 1)
	ln := min(uint64(winSize), w.hi-at)
	if need := a - at + uint64(n); need > ln {
		ln = need
	}
	if uint64(len(w.buf)) < ln {
		w.buf = make([]byte, ln)
	}
	w.n = 0
	if w.m.swapped(at, at+ln) {
		// read up to the first swapped page only
		e := w.m.pages(at, at+ln)
		ok := uint64(0)
		for _, x := range e {
			if x&(1<<62) != 0 {
				break
			}
			ok += pageSize
		}
		if ok < a-at+uint64(n) {
			w.swapped = true
			return nil
		}
		ln = ok
	}
	k, _ := w.m.f.ReadAt(w.buf[:ln], int64(at))
	w.m.throttle(k)
	w.at, w.n = at, k
	if a+uint64(n) > at+uint64(k) {
		w.swapped = false
		return nil
	}
	return w.buf[a-at : a-at+uint64(n)]
}
