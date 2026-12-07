// Package tcsample reads the allocations Google's tcmalloc samples by itself, from outside the process.
//
// MongoDB 8.0+ links tcmalloc (github.com/google/tcmalloc) statically into mongod, so neither libmhp (which redirects
// calls to a malloc in a shared library) nor a GOT rewrite can see its allocations. But tcmalloc samples allocations
// on its own: every ~N bytes allocated (heapProfilingSampleIntervalBytes in mongod, 0 = off by default) it records the
// allocation's call stack, requested and allocated size and a weight in a SampledAllocation, and keeps the samples of
// live allocations in a list (Static::sampled_allocation_recorder_) that its heap profile is built from. A sample
// is marked dead when its allocation is freed, and later reused.
//
// The Source walks that list through /proc/PID/mem every interval and turns new and dead samples into allocation
// and free events, weighted the way tcmalloc's own heap profile weighs them. It writes nothing into the target;
// switching sampling on is done through the server (see the mongostat package).
package tcsample

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/model"
	"github.com/PrzemekMalkowski/mhp/internal/sym"
	"github.com/PrzemekMalkowski/mhp/internal/track"

	"golang.org/x/sys/unix"
)

const (
	recorderSym = "_ZN8tcmalloc17tcmalloc_internal6Static28sampled_allocation_recorder_E"
	rateSym     = "_ZN8tcmalloc17tcmalloc_internal10Parameters22profile_sampling_rate_E"
	maxDepth    = 64
	maxSamples  = 4 << 20 // list length cap (a list longer than this is not tcmalloc's, or corrupt)
)

// Layout is where a SampledAllocation keeps what is read. Sample<T> {SpinLock lock; T* next; T* dead} is followed by
// a StackTrace {AllocHandle handle; void* proxy; requested_size; requested_alignment; bool size_returning;
// allocated_size; u8 access_hint; bool cold; depth; void* stack[64]; weight; absl::Time allocation_time; ...}.
type Layout struct {
	Size                                                     int // sizeof(SampledAllocation)
	Next, Dead, Handle, Req, Alloc, Depth, Stack, Weight, At int
	Span                                                     int // span_start_address: the page(s) the sampled object lives on
}

// Layout2024 is tcmalloc as vendored by MongoDB 8.0 and 8.3 (src/third_party/tcmalloc/dist): 640 bytes.
var Layout2024 = Layout{Size: 640, Next: 8, Dead: 16, Handle: 24, Req: 24 + 16, Alloc: 24 + 40, Depth: 24 + 56,
	Stack: 24 + 64, Weight: 24 + 576, At: 24 + 584, Span: 24 + 600}

// recorderSize is sizeof(SampleRecorder<SampledAllocation>): all_, the graveyard_ sample, dispose_, allocator_.
func (l Layout) recorderSize() uint64 { return uint64(8 + l.Size + 8 + 8) }

// Target is a process whose tcmalloc samples can be read.
type Target struct {
	PID      int
	Recorder uint64 // address of Static::sampled_allocation_recorder_ (its first word is the list head)
	Rate     uint64 // address of Parameters::profile_sampling_rate_ (0: not found)
	L        Layout
	Stripped bool // the executable has no .symtab (its tcmalloc globals were found in .dynsym)
	BuildID  string
	textLo   uint64 // the executable's code, where stack frames point
	textHi   uint64
}

// Find locates tcmalloc's sample list in pid's executable (it must have its symbol table: MongoDB's release builds
// do) and checks that its size matches a known layout. The error says why not.
func Find(pid int) (*Target, error) {
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	f, err := elf.Open(exe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	syms, err := findSymbols(f, recorderSym, rateSym)
	if err != nil {
		return nil, err
	}
	rec, ok := syms[recorderSym]
	if !ok {
		return nil, errors.New("no tcmalloc sample recorder in the executable (Google tcmalloc not linked in, or its symbols stripped)")
	}
	t := &Target{PID: pid, L: Layout2024, Stripped: f.Section(".symtab") == nil, BuildID: buildID(f)}
	if rec.Size != t.L.recorderSize() {
		return nil, fmt.Errorf("tcmalloc's sample recorder is %d bytes, not the %d of the known layout (another tcmalloc version)", rec.Size, t.L.recorderSize())
	}
	base, lo, hi, err := loadBase(pid, f)
	if err != nil {
		return nil, err
	}
	t.Recorder, t.textLo, t.textHi = base+rec.Value, lo, hi
	if r, ok := syms[rateSym]; ok {
		t.Rate = base + r.Value
	}
	return t, nil
}

// findSymbols looks names up in .symtab, then in .dynsym (stripped builds such as Percona Server for MongoDB's
// minimal tarballs export tcmalloc's globals), without building the whole table (mongod has over a million symbols).
func findSymbols(f *elf.File, names ...string) (map[string]elf.Symbol, error) {
	out := map[string]elf.Symbol{}
	for _, name := range []string{".symtab", ".dynsym"} {
		if sec := f.Section(name); sec != nil && len(out) < len(names) {
			if err := scanSymbols(f, sec, names, out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func scanSymbols(f *elf.File, sec *elf.Section, names []string, out map[string]elf.Symbol) error {
	data, err := sec.Data()
	if err != nil {
		return err
	}
	if int(sec.Link) >= len(f.Sections) {
		return errors.New("bad symbol table link")
	}
	strs, err := f.Sections[sec.Link].Data()
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	le := binary.LittleEndian
	for o := 0; o+24 <= len(data) && len(out) < len(names); o += 24 { // Elf64_Sym
		ni := le.Uint32(data[o:])
		if int(ni) >= len(strs) {
			continue
		}
		end := bytes.IndexByte(strs[ni:], 0)
		if end < 0 {
			continue
		}
		if n := strs[ni : int(ni)+end]; want[string(n)] {
			if _, dup := out[string(n)]; !dup && le.Uint16(data[o+6:]) != 0 { // defined here (st_shndx)
				out[string(n)] = elf.Symbol{Name: string(n), Value: le.Uint64(data[o+8:]), Size: le.Uint64(data[o+16:])}
			}
		}
	}
	return nil
}

// loadBase is where pid mapped its executable (0 for a non-PIE one), and the range of its code.
func loadBase(pid int, f *elf.File) (base, lo, hi uint64, err error) {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return 0, 0, 0, err
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	m, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, 0, 0, err
	}
	defer m.Close()
	var first uint64
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			first = p.Vaddr &^ (p.Align - 1)
			break
		}
	}
	found := false
	sc := bufio.NewScanner(m)
	for sc.Scan() {
		x := strings.Fields(sc.Text())
		if len(x) < 6 || strings.Join(x[5:], " ") != exe {
			continue
		}
		r := strings.SplitN(x[0], "-", 2)
		a, _ := strconv.ParseUint(r[0], 16, 64)
		b, _ := strconv.ParseUint(r[1], 16, 64)
		if off, _ := strconv.ParseUint(x[2], 16, 64); off == 0 && !found {
			found = true
			if f.Type == elf.ET_DYN {
				base = a - first
			}
		}
		if strings.Contains(x[1], "x") {
			if lo == 0 || a < lo {
				lo = a
			}
			hi = max(hi, b)
		}
	}
	if !found {
		return 0, 0, 0, fmt.Errorf("%s is not mapped by pid %d", exe, pid)
	}
	return base, lo, hi, nil
}

// SamplingRate is tcmalloc's current sampling interval in bytes (0: sampling off; -1: unknown).
func (t *Target) SamplingRate() int64 {
	if t.Rate == 0 {
		return -1
	}
	b := make([]byte, 8)
	if _, err := readv(t.PID, []uint64{t.Rate}, 8, b); err != nil {
		return -1
	}
	return int64(binary.LittleEndian.Uint64(b))
}

// readv reads n bytes at each address into out (len(addrs)*n), in batches; it returns how many were read whole.
// A node that cannot be read (unmapped meanwhile) is left zeroed.
func readv(pid int, addrs []uint64, n int, out []byte) (int, error) {
	const batch = 1024
	ok := 0
	for i := 0; i < len(addrs); i += batch {
		j := min(i+batch, len(addrs))
		local := []unix.Iovec{{Base: &out[i*n], Len: uint64((j - i) * n)}}
		remote := make([]unix.RemoteIovec, j-i)
		for k := i; k < j; k++ {
			remote[k-i] = unix.RemoteIovec{Base: uintptr(addrs[k]), Len: n}
		}
		got, err := unix.ProcessVMReadv(pid, local, remote, 0)
		if err != nil && got <= 0 {
			if errors.Is(err, unix.ESRCH) {
				return ok, err
			}
			// one bad address stops the batch: read the rest one by one
			for k := i; k < j; k++ {
				one := []unix.Iovec{{Base: &out[k*n], Len: uint64(n)}}
				if g, _ := unix.ProcessVMReadv(pid, one, []unix.RemoteIovec{{Base: uintptr(addrs[k]), Len: n}}, 0); g == n {
					ok++
				}
			}
			continue
		}
		if got < (j-i)*n { // partial: the reads stop at the first failure
			ok += got / n
			for k := i + got/n + 1; k < j; k++ {
				one := []unix.Iovec{{Base: &out[k*n], Len: uint64(n)}}
				if g, _ := unix.ProcessVMReadv(pid, one, []unix.RemoteIovec{{Base: uintptr(addrs[k]), Len: n}}, 0); g == n {
					ok++
				}
			}
			continue
		}
		ok += j - i
	}
	return ok, nil
}

// Sample is one live sampled allocation.
type Sample struct {
	Handle    int64
	Requested uint64
	Allocated uint64
	Bytes     int64 // what it stands for: weight * allocated / (requested + 1), as tcmalloc's heap profile counts it
	At        time.Time
	Span      uint64   // start of the span holding the object (sampled objects get their own span); 0: unknown
	Stack     []uint64 // leaf first
}

type node struct {
	handle int64 // of the live allocation it was last seen holding (0: none)
	freed  int64 // handle last seen freed: a sample revived but not yet rewritten still shows it
}

// Source emits tcmalloc's samples as heap deltas.
type Source struct {
	T        *Target
	Sym      *sym.Symbolizer
	Interval time.Duration
	Area     func([]string) string // sub-system of a stack (per-area peaks, and Gap)
	// Gap, when set, is asked every interval for the memory tcmalloc holds for the program that the samples do not
	// cover (allocated before sampling was on): see gap.go.
	Gap *Gap

	tr        *track.Tracker
	nodes     map[uint64]*node
	order     []uint64 // every sample seen, newest first is not needed: the list only grows at its head
	head      uint64
	sampled   uint64
	lastRate  int64
	lastPass  time.Duration // whole pass, symbolizing new stacks included
	lastRead  time.Duration // the part spent reading mongod's memory: what the backoff protects
	corrupted int
}

func (s *Source) init() {
	if s.nodes == nil {
		s.nodes = map[uint64]*node{}
		s.tr = track.New(s.T.PID, s.Sym)
		s.tr.Area = s.Area
	}
}

func le64(b []byte, o int) uint64 { return binary.LittleEndian.Uint64(b[o:]) }

// newNodes walks the list from its head to the first sample already known: tcmalloc only ever adds samples at the
// head (a freed sample stays in the list, marked dead, until it is reused in place).
func (s *Source) newNodes() ([]uint64, error) {
	b := make([]byte, 8)
	if n, err := readv(s.T.PID, []uint64{s.T.Recorder}, 8, b); err != nil || n != 1 {
		return nil, fmt.Errorf("reading tcmalloc's sample list head: %v", err)
	}
	h := le64(b, 0)
	var fresh []uint64
	hdr := make([]byte, 24)
	for p := h; p != 0 && s.nodes[p] == nil; {
		if p%8 != 0 || len(s.nodes)+len(fresh) > maxSamples {
			return fresh, fmt.Errorf("tcmalloc's sample list looks corrupt at 0x%x", p)
		}
		if n, _ := readv(s.T.PID, []uint64{p}, 24, hdr); n != 1 {
			return fresh, fmt.Errorf("tcmalloc's sample list: cannot read 0x%x", p)
		}
		fresh = append(fresh, p)
		p = le64(hdr, s.T.L.Next)
	}
	s.head = h
	return fresh, nil
}

// decode reads a full sample record; ok false when it does not look like a live sampled allocation.
func (s *Source) decode(b []byte) (Sample, bool) {
	l := s.T.L
	sm := Sample{Handle: int64(le64(b, l.Handle)), Requested: le64(b, l.Req), Allocated: le64(b, l.Alloc)}
	if l.Span > 0 && l.Span+8 <= len(b) {
		sm.Span = le64(b, l.Span)
	}
	depth := le64(b, l.Depth)
	if depth == 0 || depth > maxDepth || sm.Allocated == 0 || sm.Allocated < sm.Requested {
		return sm, false
	}
	sm.Stack = make([]uint64, depth)
	for i := range sm.Stack {
		sm.Stack[i] = le64(b, l.Stack+8*i)
	}
	if a := sm.Stack[min(1, len(sm.Stack)-1)]; a < s.T.textLo || a >= s.T.textHi { // frame 1 is malloc / new
		return sm, false
	}
	w := le64(b, l.Weight)
	if w == 0 {
		sm.Bytes = int64(sm.Allocated)
	} else {
		sm.Bytes = int64(float64(w)*float64(sm.Allocated)/float64(sm.Requested+1) + 0.5)
	}
	if sec := int64(le64(b, l.At)); sec > 0 {
		sm.At = time.Unix(sec, int64(binary.LittleEndian.Uint32(b[l.At+8:]))/4) // absl::Duration: s, 1/4 ns
	}
	return sm, true
}

// Pass reads the list once and returns the deltas.
func (s *Source) Pass() (track.Acc, error) {
	s.init()
	t0 := time.Now()
	acc := track.Acc{}
	var read time.Duration
	defer func() { s.lastPass, s.lastRead = time.Since(t0), read }()
	r0 := time.Now()
	fresh, err := s.newNodes()
	read += time.Since(r0)
	for _, p := range fresh {
		s.nodes[p] = &node{}
	}
	s.order = append(fresh, s.order...)
	if err != nil && len(fresh) == 0 {
		return acc, err
	}
	// liveness of every sample: dead pointer and handle (the first 48 bytes)
	l := s.T.L
	const hn = 48
	hdrs := make([]byte, len(s.order)*hn)
	r0 = time.Now()
	_, err = readv(s.T.PID, s.order, hn, hdrs)
	read += time.Since(r0)
	if err != nil {
		return acc, err
	}
	var need []uint64
	for i, p := range s.order {
		h := hdrs[i*hn : (i+1)*hn]
		nd := s.nodes[p]
		dead, handle := le64(h, l.Dead) != 0, int64(le64(h, l.Handle))
		if nd.handle != 0 && (dead || handle != nd.handle) { // freed (and maybe reused already)
			s.free(acc, nd.handle)
			nd.freed, nd.handle = nd.handle, 0
		}
		if !dead && nd.handle == 0 && handle != nd.freed && handle != 0 {
			need = append(need, p)
		}
	}
	if len(need) > 0 {
		full := make([]byte, len(need)*l.Size)
		r0 = time.Now()
		readv(s.T.PID, need, l.Size, full)
		read += time.Since(r0)
		for i, p := range need {
			b := full[i*l.Size : (i+1)*l.Size]
			if le64(b, l.Dead) != 0 {
				continue
			}
			sm, ok := s.decode(b)
			if !ok {
				s.corrupted++
				continue
			}
			s.nodes[p].handle = sm.Handle
			s.alloc(acc, sm)
			s.sampled++
		}
	}
	return acc, nil
}

// slot builds a libmhp ring slot (track.Event's input) for a sample: the handle stands for the pointer.
func slot(typ uint32, handle int64, size uint64, weight int64, stack []uint64) []byte {
	b := make([]byte, track.SlotSize)
	le := binary.LittleEndian
	le.PutUint32(b[8:], typ)
	le.PutUint32(b[12:], 0) // tcmalloc does not record the thread
	le.PutUint64(b[16:], uint64(handle))
	le.PutUint64(b[24:], size)
	le.PutUint64(b[32:], uint64(weight))
	d := min(len(stack), track.MaxDepth)
	le.PutUint16(b[40:], uint16(d))
	for i := 0; i < d; i++ {
		le.PutUint64(b[48+8*i:], stack[i])
	}
	return b
}

func (s *Source) alloc(acc track.Acc, sm Sample) {
	s.tr.At = sm.At // tcmalloc's own allocation time: samples found at attach keep their age
	s.tr.Addr = sm.Span
	s.tr.Event(slot(track.EvAlloc, sm.Handle, sm.Requested, sm.Bytes, sm.Stack), acc)
}

func (s *Source) free(acc track.Acc, handle int64) {
	s.tr.Event(slot(track.EvFree, handle, 0, 0, nil), acc)
}

// Thread is the name given to the thread column of sampled allocations: tcmalloc does not record which thread
// allocated.
const Thread = "(thread not recorded)"

func (s *Source) Run(ctx context.Context, out chan<- model.Tick) error {
	s.init()
	every := s.Interval
	if every == 0 {
		every = time.Second
	}
	for {
		acc, err := s.Pass()
		if err != nil {
			if _, e := os.Stat(fmt.Sprintf("/proc/%d", s.T.PID)); e != nil {
				return fmt.Errorf("target %d exited", s.T.PID)
			}
		}
		s.lastRate = s.T.SamplingRate()
		ds := acc.Deltas()
		for i := range ds {
			ds[i].TID, ds[i].Thread = -1, Thread
		}
		if s.Gap != nil {
			ds = append(ds, s.Gap.deltas(s.tr)...)
		}
		t := model.Tick{T: time.Now(), Allocs: ds, Tracer: &model.TracerStats{Name: "tcmalloc", Sampled: s.sampled,
			TableDrops: uint64(s.corrupted), SampleRate: uint64(max(0, s.lastRate)), LivePtrs: s.tr.Live()}}
		t.PeakRise, t.AreaRise = s.tr.TakePeak()
		t.Ages = s.tr.AgesDue(t.T)
		t.Nodes = s.tr.NodesDue(t.T)
		select {
		case out <- t:
		case <-ctx.Done():
			return nil
		}
		select {
		case <-time.After(backoff(every, s.lastRead)):
		case <-ctx.Done():
			return nil
		}
	}
}

// backoff is the wait before the next pass: every, stretched to 50 times the time the last pass spent reading
// mongod's memory (so reading stays under ~2% of a core however many samples there are), up to 10 intervals.
// Symbolizing new stacks is mhp's own work and does not count: counting it once made mhp skip a minute after a
// burst of new stacks.
func backoff(every, read time.Duration) time.Duration {
	return min(max(every, 50*read), 10*every)
}

// Rate is the sampling interval read at the last pass (-1: unknown).
func (s *Source) Rate() int64 { return s.lastRate }

func buildID(f *elf.File) string {
	sec := f.Section(".note.gnu.build-id")
	if sec == nil {
		return ""
	}
	b, err := sec.Data()
	if err != nil || len(b) < 16 {
		return ""
	}
	namesz, descsz := binary.LittleEndian.Uint32(b[0:]), binary.LittleEndian.Uint32(b[4:])
	off := 12 + (namesz+3)&^3
	if int(off+descsz) > len(b) {
		return ""
	}
	return fmt.Sprintf("%x", b[off:off+descsz])
}
