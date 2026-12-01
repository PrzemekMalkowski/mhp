package heapscan

// glibc keeps freed small chunks in per-thread caches (tcache) and in the arenas' fastbins without clearing the
// in-use bit of the chunk after them, so a walk would count them as live. Both are found from glibc's own lists.

const (
	tcacheStruct    = 0x290 // chunk of a tcache_perthread_struct {u16 counts[64]; entries[64]}, glibc >= 2.30
	tcacheStructOld = 0x250 // {u8 counts[64]; entries[64]}, glibc 2.26 - 2.29
	msFastbins      = 16    // offsetof(struct malloc_state, fastbinsY), x86-64
	msNext          = 2160  // offsetof(struct malloc_state, next)
	maxChain        = 1 << 17
)

// readAt reads n bytes at a (nil when not readable).
func (m *memReader) readAt(a uint64, n int) []byte {
	b := make([]byte, n)
	k, _ := m.f.ReadAt(b, int64(a))
	m.throttle(k)
	if k < n {
		return nil
	}
	return b
}

// tcacheKeys reads the thread caches found in the walk: every chunk in a cache holds the cache's key in its second
// word (glibc >= 2.34: one random value for the process; before: the address of the thread's cache).
func (s *scanner) tcacheKeys() map[uint64]bool {
	keys := map[uint64]bool{}
	for _, p := range s.tcache {
		b := s.m.readAt(p, tcacheStruct-16)
		if b == nil {
			continue
		}
		for _, old := range []bool{false, true} {
			cw, eo := 2, 128
			if old {
				cw, eo = 1, 64
			}
			ok, first := true, uint64(0)
			for i := 0; i < 64 && ok; i++ {
				c := int(b[i*cw])
				if cw == 2 {
					c = int(le16(b, i*2))
				}
				e := le64(b, eo+i*8)
				ok = (c == 0) == (e == 0) && e%16 == 0 && c <= 1024
				if e != 0 && first == 0 {
					first = e
				}
			}
			if ok && first != 0 {
				if k := s.m.readAt(first+8, 8); k != nil {
					keys[le64(k, 0)] = true
				}
				break
			}
		}
	}
	delete(keys, 0)
	return keys
}

// allArenas follows the arenas' ring (malloc_state.next) from those the sub-heaps named; it includes the main arena,
// which lives in libc's data.
func allArenas(m *memReader, known map[uint64]bool) []uint64 {
	seen := map[uint64]bool{}
	for a := range known {
		for p := a; p != 0 && !seen[p] && len(seen) < 1<<14; {
			seen[p] = true
			b := m.readAt(p+msNext, 8)
			if b == nil {
				break
			}
			if p = le64(b, 0); p%8 != 0 {
				break
			}
		}
		break // one ring holds them all
	}
	for a := range known {
		seen[a] = true
	}
	out := make([]uint64, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	return out
}

// fastbinChunks lists the chunks in the arenas' fastbins. Their links are mangled since glibc 2.32 (safe-linking:
// stored = (address of the link >> 12) ^ next).
func fastbinChunks(m *memReader, arenas []uint64) map[uint64]bool {
	out := map[uint64]bool{}
	for _, a := range arenas {
		heads := m.readAt(a+msFastbins, 80)
		if heads == nil {
			continue
		}
		for i := 0; i < 10; i++ {
			p := le64(heads, i*8)
			for n := 0; p != 0 && p%16 == 0 && !out[p] && n < maxChain; n++ {
				out[p] = true
				b := m.readAt(p+16, 8)
				if b == nil {
					break
				}
				fd := le64(b, 0)
				next := ((p + 16) >> 12) ^ fd
				if next%16 != 0 {
					next = fd // glibc before 2.32
				}
				p = next
			}
		}
	}
	return out
}

// dropFree leaves out the chunks found in a thread cache or a fastbin.
func (s *scanner) dropFree() {
	s.snap.tcacheKeys = s.tcacheKeys()
	s.snap.arenas = allArenas(s.m, s.arenas)
	fast := fastbinChunks(s.m, s.snap.arenas)
	drop := map[int]bool{}
	for _, r := range s.small {
		if s.snap.isTcacheKey(r.w8) {
			drop[r.i] = true
		}
	}
	s.small, s.tcache = nil, nil
	for i := range s.snap.blocks {
		if b := &s.snap.blocks[i]; b.where == inHeap && b.kind == Plain && fast[b.chunk] {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return
	}
	out := s.snap.blocks[:0]
	for i, b := range s.snap.blocks {
		if drop[i] {
			s.snap.Stats.ByKind[b.kind] -= b.bytes()
			s.snap.Stats.Cached += b.bytes()
			continue
		}
		out = append(out, b)
	}
	s.snap.blocks = out
}

func (s *Snapshot) isTcacheKey(w uint64) bool { return s.tcacheKeys[w] }

func le16(b []byte, o int) uint16 { return uint16(b[o]) | uint16(b[o+1])<<8 }
