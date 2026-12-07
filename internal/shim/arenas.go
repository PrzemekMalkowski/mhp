package shim

import (
	"bytes"
	"encoding/xml"
	"io"
	"strconv"
	"strings"

	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// ParseMallocInfo reads glibc's malloc_info() XML (version 1, glibc 2.10 and later). A truncated document (more
// arenas than the buffer held) yields the arenas read completely and truncated = true; the process-wide totals
// are then summed from those arenas.
func ParseMallocInfo(b []byte) (st *model.ArenaStats, truncated bool) {
	st = &model.ArenaStats{}
	d := xml.NewDecoder(bytes.NewReader(b))
	var cur *model.Arena
	depth, done := 0, false
	attr := func(e xml.StartElement, k string) string {
		for _, a := range e.Attr {
			if a.Name.Local == k {
				return a.Value
			}
		}
		return ""
	}
	num := func(e xml.StartElement, k string) int64 { n, _ := strconv.ParseInt(attr(e, k), 10, 64); return n }
	var totFree, totSize, totMax int64
	haveTot := map[string]bool{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil { // cut mid-element: keep what was complete
			truncated = true
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			depth++
			switch e.Name.Local {
			case "heap":
				n, _ := strconv.Atoi(attr(e, "nr"))
				cur = &model.Arena{N: n}
			case "size", "unsorted":
				if cur == nil {
					continue
				}
				from, to, total := num(e, "from"), num(e, "to"), num(e, "total")
				switch {
				case from < 1024:
					cur.FreeSmall += total
				case from < 128<<10:
					cur.FreeMid += total
				default:
					cur.FreeLarge += total
				}
				if total > 0 && to > cur.Largest {
					cur.Largest = to
				}
			case "total":
				count, size := num(e, "count"), num(e, "size")
				if cur != nil {
					switch attr(e, "type") {
					case "fast":
						cur.FastFree = size
						cur.Free += size
						cur.FreeChunks += count
					case "rest":
						cur.Free += size
						cur.FreeChunks += count
					}
				} else {
					switch attr(e, "type") {
					case "fast", "rest":
						totFree += size
						haveTot["free"] = true
					case "mmap":
						st.MmapChunks, st.Mmapped = count, size
					}
				}
			case "system":
				size := num(e, "size")
				switch t := attr(e, "type"); {
				case cur != nil && t == "current":
					cur.Size = size
				case cur != nil && t == "max":
					cur.MaxSize = size
				case cur == nil && t == "current":
					totSize, haveTot["size"] = size, true
				case cur == nil && t == "max":
					totMax, haveTot["max"] = size, true
				}
			case "aspace":
				if cur != nil && attr(e, "type") == "subheaps" {
					cur.Subheaps = num(e, "size")
				}
			}
		case xml.EndElement:
			depth--
			switch e.Name.Local {
			case "heap":
				if cur != nil {
					// malloc_info counts the top chunk in "rest" but lists only the bins (fastbins included)
					cur.Top = max(0, cur.Free-cur.FreeSmall-cur.FreeMid-cur.FreeLarge)
					st.Top += cur.Top
					st.Arenas = append(st.Arenas, *cur)
					cur = nil
				}
			case "malloc":
				done = true
			}
		}
	}
	if !done {
		truncated = true
	}
	for _, a := range st.Arenas {
		if !haveTot["free"] {
			st.Free += a.Free
		}
		if !haveTot["size"] {
			st.Size += a.Size
		}
		if !haveTot["max"] {
			st.MaxSize += a.MaxSize
		}
	}
	if haveTot["free"] {
		st.Free = totFree
	}
	if haveTot["size"] {
		st.Size = totSize
	}
	if haveTot["max"] {
		st.MaxSize = totMax
	}
	st.Truncated = truncated
	return st, truncated
}

// ParseJemalloc reads libmhp's jemalloc per-arena text: "jemalloc NARENAS PAGE", then per arena "I NTHREADS
// PACTIVE PDIRTY PMUZZY MAPPED RETAINED RESIDENT BASE SMALL LARGE DIRTY_DECAY_MS MUZZY_DECAY_MS" (pages for the
// P fields, bytes for the rest). nil when b is not that text.
func ParseJemalloc(b []byte) *model.ArenaStats {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	h := strings.Fields(lines[0])
	if len(h) != 3 || h[0] != "jemalloc" {
		return nil
	}
	narenas, _ := strconv.Atoi(h[1])
	page, _ := strconv.ParseInt(h[2], 10, 64)
	if page <= 0 {
		page = 4096
	}
	st := &model.ArenaStats{Allocator: "jemalloc", NArenas: narenas, Arenas: []model.Arena{}}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 13 {
			continue
		}
		v := make([]int64, len(f))
		for i, x := range f {
			v[i], _ = strconv.ParseInt(x, 10, 64)
		}
		a := model.Arena{N: int(v[0]), Threads: int(v[1]), Active: v[2] * page, Dirty: v[3] * page, Muzzy: v[4] * page,
			Mapped: v[5], Retained: v[6], Resident: v[7], Base: v[8], Small: v[9], Large: v[10], DirtyDecayMs: v[11], MuzzyDecayMs: v[12]}
		// the glibc-style totals, for code that only reads those: size = what the arena holds, free = what it keeps
		a.Free = max(0, a.Active-a.Small-a.Large) + a.Dirty + a.Muzzy
		a.Size = a.Small + a.Large + a.Free
		st.Size += a.Size
		st.Free += a.Free
		st.Arenas = append(st.Arenas, a)
	}
	return st
}
