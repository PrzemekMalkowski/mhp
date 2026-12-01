package heapscan

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"log"
	"time"
	"unsafe"

	"github.com/PrzemekMalkowski/mhp/internal/classify"
	"github.com/PrzemekMalkowski/mhp/internal/model"

	"golang.org/x/sys/unix"
)

// Label is the frame naming what a block is: its instrument, or why it has none.
func (s *Snapshot) label(b *block, names Names) string {
	switch {
	case b.kind == Plain && b.where == inMmap:
		return classify.BeforeNoHeaderMapped
	case b.kind == Plain:
		return classify.BeforeNoHeader
	case b.key == 0:
		return classify.BeforeNotInstrumented
	}
	if n, ok := names[uint32(b.key)]; ok {
		return "[" + n + "]"
	}
	return fmt.Sprintf("[P_S memory key %d]", b.key)
}

// Source feeds a snapshot to the aggregator: one tick with what each label holds, then, every Every (stretched to
// 100x what a pass costs), the blocks found freed since. libmhp ignores frees of pointers it did not sample, so
// frees are found by reading again what identifies each block: its chunk header, the next chunk's in-use bit, its
// server header (my_free also overwrites my_malloc's magic), and for small plain blocks the thread-cache key.
// A block reused at the same address for the same kind of data still counts as the old one.
type Source struct {
	Snap  *Snapshot
	Names Names
	Every time.Duration
	Rate  int64
	// Info is updated with what is left (for the UI's context): set before Run.
	Info func(left int64, blocks int, pass time.Duration)
}

func (s *Source) Run(ctx context.Context, out chan<- model.Tick) error {
	lowPriority()
	sn := s.Snap
	type acc struct{ bytes, n, max int64 }
	sum := func(bs []block) map[string]*acc {
		m := map[string]*acc{}
		for i := range bs {
			l := sn.label(&bs[i], s.Names)
			a := m[l]
			if a == nil {
				a = &acc{}
				m[l] = a
			}
			a.bytes += bs[i].bytes()
			a.n++
			a.max = max(a.max, bs[i].bytes())
		}
		return m
	}
	emit := func(m map[string]*acc, free bool) error {
		t := model.Tick{T: time.Now()}
		for l, a := range m {
			d := model.AllocDelta{Kind: model.KindBefore, Stack: []string{classify.BeforeAttach, l}, TID: 0,
				Thread: classify.BeforeAttachThread, N: a.n, Max: a.max}
			if free {
				d.Free = a.bytes
			} else {
				d.Alloc = a.bytes
			}
			t.Allocs = append(t.Allocs, d)
		}
		select {
		case out <- t:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// a source that returns stops mhp: wait for the end whatever happens here
	defer func() { <-ctx.Done() }()
	if err := emit(sum(sn.blocks), false); err != nil {
		return nil
	}
	every := max(s.Every, 5*time.Second)
	var left int64
	for i := range sn.blocks {
		left += sn.blocks[i].bytes()
	}
	if s.Info != nil {
		s.Info(left, len(sn.blocks), 0)
	}
	for len(sn.blocks) > 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
		t0 := time.Now()
		freed, err := s.check(ctx)
		if err != nil {
			if errors.Is(err, unix.ESRCH) {
				return nil
			}
			log.Printf("heap scan: checking the blocks found before attach: %v (stopped; what is left stays counted)", err)
			return nil
		}
		pass := time.Since(t0)
		every = max(s.Every, 100*pass)
		if len(freed) > 0 {
			for i := range freed {
				left -= freed[i].bytes()
			}
			if err := emit(sum(freed), true); err != nil {
				return nil
			}
		}
		if s.Info != nil {
			s.Info(left, len(sn.blocks), pass)
		}
	}
	return nil
}

// span is a piece of the target's memory a check needs.
type span struct{ lo, hi uint64 }

// needs lists what identifies block b: its chunk size word, its header (or for plain blocks the word the thread
// cache overwrites), and the next chunk's size word (in-use bit). Spans of small blocks are one read.
func (b *block) needs(dst []span) []span {
	switch b.where {
	case inPages:
		return append(dst, span{b.chunk, b.chunk + 24}, span{b.chunk + pageSize - 4, b.chunk + pageSize})
	case inMmap:
		return append(dst, span{b.chunk + 8, b.chunk + 16 + uint64(b.hdr) + 24})
	}
	if b.size <= 8<<10 {
		return append(dst, span{b.chunk + 8, b.chunk + b.size + 16})
	}
	return append(dst, span{b.chunk + 8, b.chunk + 16 + uint64(b.hdr) + 24}, span{b.chunk + b.size + 8, b.chunk + b.size + 16})
}

// alive decides from the bytes read whether b is still the block it was. at(a, n) returns the n bytes at a, nil
// when they could not be read (unmapped: freed); skip means they were not read (swapped out: assume alive).
func (b *block) alive(at func(a uint64, n int) ([]byte, bool), sn *Snapshot, fast map[uint64]bool) bool {
	get := at
	if b.where == inPages {
		h, ok := get(b.chunk, 24)
		if !ok {
			return true
		}
		e, ok2 := get(b.chunk+pageSize-4, 4)
		if !ok2 {
			return true
		}
		return h != nil && e != nil && crc32.ChecksumIEEE(h) == b.fp && le32(e, 0) == pageSize
	}
	if b.where == inHeap && fast[b.chunk] {
		return false
	}
	sw, ok := get(b.chunk+8, 8)
	if !ok {
		return true
	}
	if sw == nil {
		return false
	}
	sz := le64(sw, 0)
	if sz&^7 != b.size || (sz&2 != 0) != (b.where == inMmap) {
		return false
	}
	mem := b.chunk + 16
	if b.kind != Plain {
		h, ok := get(mem+uint64(b.hdr), 24)
		if ok && (h == nil || crc32.ChecksumIEEE(h) != b.fp) {
			return false
		}
	} else if b.where == inHeap && b.size <= tcacheMax && len(sn.tcacheKeys) > 0 {
		if w, ok := get(mem+8, 8); ok && w != nil && sn.isTcacheKey(le64(w, 0)) {
			return false
		}
	}
	if b.where == inHeap {
		nx, ok := get(b.chunk+b.size+8, 8)
		if ok && (nx == nil || le64(nx, 0)&1 == 0) {
			return false
		}
	}
	return true
}

const (
	maxRun   = 1 << 20 // merged read size
	mergeGap = 512     // spans closer than this are read as one
	batchMem = 8 << 20 // bytes read per process_vm_readv batch
	maxIov   = 1024
)

// check reads every block's identifying bytes again, in address order and in batches, and removes the freed ones.
func (s *Source) check(ctx context.Context) ([]block, error) {
	sn := s.Snap
	m, err := openMem(sn.PID, s.Rate)
	if err != nil {
		return nil, err
	}
	defer m.close()
	fast := fastbinChunks(m, sn.arenas)
	var freed []block
	keep := sn.blocks[:0]
	var spans []span
	i := 0
	for i < len(sn.blocks) {
		if ctx.Err() != nil {
			keep = append(keep, sn.blocks[i:]...)
			break
		}
		// a batch: blocks i..j, their spans merged into runs
		var runs []span
		total := uint64(0)
		j := i
		for j < len(sn.blocks) && total < batchMem && len(runs) < maxIov {
			spans = sn.blocks[j].needs(spans[:0])
			for _, sp := range spans {
				if n := len(runs); n > 0 && sp.lo <= runs[n-1].hi+mergeGap && sp.hi-runs[n-1].lo <= maxRun && sp.lo >= runs[n-1].lo {
					if sp.hi > runs[n-1].hi {
						total += sp.hi - runs[n-1].hi
						runs[n-1].hi = sp.hi
					}
					continue
				}
				runs = append(runs, sp)
				total += sp.hi - sp.lo
			}
			j++
		}
		data, state, err := m.readRuns(sn.PID, runs)
		if err != nil {
			return nil, err
		}
		at := func(a uint64, n int) ([]byte, bool) {
			k := searchRun(runs, a)
			if k < 0 || a+uint64(n) > runs[k].hi {
				return nil, true // not among the runs: cannot happen; count as unreadable
			}
			switch state[k] {
			case runSkipped:
				return nil, false
			case runFailed:
				return nil, true
			}
			o := data[k] + int(a-runs[k].lo)
			return m.buf[o : o+n], true
		}
		for ; i < j; i++ {
			if sn.blocks[i].alive(at, sn, fast) {
				keep = append(keep, sn.blocks[i])
			} else {
				freed = append(freed, sn.blocks[i])
			}
		}
	}
	sn.blocks = keep
	return freed, nil
}

func searchRun(runs []span, a uint64) int {
	lo, hi := 0, len(runs)
	for lo < hi {
		mid := (lo + hi) / 2
		if runs[mid].hi <= a {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(runs) && runs[lo].lo <= a {
		return lo
	}
	return -1
}

const (
	runRead uint8 = iota
	runSkipped
	runFailed
)

// readRuns reads the runs with process_vm_readv into m.buf (data[k]: run k's offset), skipping runs on swapped-out
// pages; a run that cannot be read (unmapped) is marked failed.
func (m *memReader) readRuns(pid int, runs []span) ([]int, []uint8, error) {
	total := 0
	for _, r := range runs {
		total += int(r.hi - r.lo)
	}
	if cap(m.buf) < total {
		m.buf = make([]byte, total)
	}
	m.buf = m.buf[:total]
	data := make([]int, len(runs))
	state := make([]uint8, len(runs))
	var local []unix.Iovec
	var remote []unix.RemoteIovec
	var idx []int
	o := 0
	for k, r := range runs {
		data[k] = o
		n := int(r.hi - r.lo)
		if m.swapped(r.lo, r.hi) {
			state[k] = runSkipped
		} else {
			iv := unix.Iovec{Base: (*byte)(unsafe.Pointer(&m.buf[o]))}
			iv.SetLen(n)
			local = append(local, iv)
			remote = append(remote, unix.RemoteIovec{Base: uintptr(r.lo), Len: n})
			idx = append(idx, k)
		}
		o += n
	}
	for len(remote) > 0 {
		n, err := unix.ProcessVMReadv(pid, local, remote, 0)
		if err != nil && n <= 0 {
			if err == unix.EFAULT || err == unix.ENOMEM {
				n = 0 // the first run is unreadable
			} else {
				return nil, nil, err
			}
		}
		m.throttle(max(n, 0))
		// runs read completely, then the one it stopped in (unreadable)
		done := 0
		for done < len(remote) && n >= remote[done].Len {
			n -= remote[done].Len
			done++
		}
		if done == len(remote) {
			break
		}
		state[idx[done]] = runFailed
		local, remote, idx = local[done+1:], remote[done+1:], idx[done+1:]
	}
	return data, state, nil
}
