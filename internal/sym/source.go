package sym

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// SourceLoc is where a function is defined, from DWARF line info via llvm-symbolizer.
type SourceLoc struct {
	File   string `json:"file"` // as compiled, cleaned (relative to the source tree when the build used relative paths)
	Line   int    `json:"line"`
	Object string `json:"object"` // mapped object the function lives in, e.g. /usr/sbin/mysqld
	// Also: other functions shown under the same frame name (overloads, template instances, same name in another
	// object), when they are defined elsewhere. Frame names drop parameter and template types, so mhp cannot tell
	// which of them a sample was in.
	Also []SourceLoc `json:"also,omitempty"`
}

type fnAt struct {
	file, object string
	addr         uint64
	clone        bool // compiler-split part (.cold, .part.N, .isra...): its first line is not the definition
}

// sources looks up function definitions with one long-running llvm-symbolizer per ELF file. It parses only the
// compilation unit it needs, so mhp never loads the (GB-sized, compressed) DWARF of mysqld itself. The first lookup
// in a file takes a few seconds.
type sources struct {
	mu    sync.Mutex
	byFn  map[string]*SourceLoc // frame name -> location (nil = unknown)
	byN   map[string]int        // frame name -> how many seen functions byFn's entry was worked out from
	procs map[string]*symProc
	index map[string][]fnAt // frame name -> every function with that name, built from the loaded objects
	n     int               // objects indexed
}

// maxDefs bounds the definitions looked up for one frame name (a common name like operator() can have thousands).
const maxDefs = 8

type symProc struct {
	in  io.Writer
	out *bufio.Reader
}

// Source returns where the function shown as frame name was defined.
func (s *Symbolizer) Source(name string) (SourceLoc, bool) {
	s.src.mu.Lock()
	defer s.src.mu.Unlock()
	s.mu.Lock()
	nSeen := len(s.seen[name])
	if l, ok := s.src.byFn[name]; ok && s.src.byN[name] == nSeen { // redone when another function shows up under the name
		s.mu.Unlock()
		if l == nil {
			return SourceLoc{}, false
		}
		return *l, true
	}
	if s.src.byFn == nil {
		s.src.byFn, s.src.byN, s.src.procs = map[string]*SourceLoc{}, map[string]int{}, map[string]*symProc{}
	}
	for _, m := range s.maps { // normally already loaded by symbolization
		if s.objs[m.path] == nil {
			s.objs[m.path] = s.load(m.path)
		}
	}
	// the functions actually seen under this name; the index (every function with the name) only for a name never
	// resolved here, e.g. one typed by hand
	var cand []fnAt
	for at := range s.seen[name] {
		cand = append(cand, at)
	}
	if len(cand) == 0 {
		if s.src.index == nil || s.src.n != len(s.objs) {
			s.src.index, s.src.n = map[string][]fnAt{}, len(s.objs)
			for obj, o := range s.objs {
				if o.file == "" {
					continue
				}
				for _, sy := range o.syms {
					p := pretty(sy.name)
					s.src.index[p] = append(s.src.index[p], fnAt{file: o.file, object: obj, addr: sy.addr, clone: strings.Contains(sy.name, ".")})
				}
			}
		}
		cand = append(cand, s.src.index[name]...)
	}
	s.mu.Unlock()
	loc := s.src.define(cand)
	s.src.byFn[name], s.src.byN[name] = loc, nSeen
	if loc == nil {
		return SourceLoc{}, false
	}
	return *loc, true
}

// define looks up the definitions of candidate functions: one location, with Also listing the others when they are
// defined in different places. Compiler-split parts (.cold, .part.N) count only when nothing else is there: their
// first line is not the definition.
func (c *sources) define(cand []fnAt) *SourceLoc {
	whole := cand[:0:0]
	for _, at := range cand {
		if !at.clone {
			whole = append(whole, at)
		}
	}
	if len(whole) > 0 {
		cand = whole
	}
	sort.Slice(cand, func(i, j int) bool {
		if cand[i].object != cand[j].object {
			return cand[i].object < cand[j].object
		}
		return cand[i].addr < cand[j].addr
	})
	if len(cand) > maxDefs {
		cand = cand[:maxDefs]
	}
	var locs []SourceLoc
	seen := map[string]bool{}
	for _, at := range cand {
		l := c.lookup(at.file, at.addr)
		if l == nil {
			continue
		}
		l.Object = at.object
		if k := fmt.Sprintf("%s\x00%s:%d", l.Object, l.File, l.Line); !seen[k] {
			seen[k] = true
			locs = append(locs, *l)
		}
	}
	if len(locs) == 0 {
		return nil
	}
	sort.Slice(locs, func(i, j int) bool {
		if locs[i].File != locs[j].File {
			return locs[i].File < locs[j].File
		}
		return locs[i].Line < locs[j].Line
	})
	loc := locs[0]
	if len(locs) > 1 {
		loc.Also = locs[1:]
	}
	return &loc
}

func (c *sources) lookup(file string, addr uint64) *SourceLoc {
	p := c.procs[file]
	if p == nil {
		cmd := exec.Command("llvm-symbolizer", "--output-style=JSON", "--obj="+file)
		in, err1 := cmd.StdinPipe()
		out, err2 := cmd.StdoutPipe()
		if err1 != nil || err2 != nil || cmd.Start() != nil {
			c.procs[file] = &symProc{} // not installed: remember the failure
			return nil
		}
		p = &symProc{in: in, out: bufio.NewReader(out)}
		c.procs[file] = p
	}
	if p.in == nil {
		return nil
	}
	if _, err := fmt.Fprintf(p.in, "0x%x\n", addr); err != nil {
		p.in = nil
		return nil
	}
	line, err := p.out.ReadString('\n')
	if err != nil {
		p.in = nil
		return nil
	}
	var r struct {
		Symbol []struct {
			FileName, StartFileName string
			Line, StartLine         int
		}
	}
	if json.Unmarshal([]byte(line), &r) != nil || len(r.Symbol) == 0 {
		return nil
	}
	sy := r.Symbol[len(r.Symbol)-1]        // outermost frame when the entry is inlined
	f, l := sy.StartFileName, sy.StartLine // the definition; StartFileName is empty when it equals FileName
	if f == "" {
		f = sy.FileName
	}
	if l == 0 {
		l = sy.Line
	}
	if f == "" || l == 0 {
		return nil
	}
	return &SourceLoc{File: cleanSource(f), Line: l}
}

// treeDir is the source tree's own directory when a build kept it in its paths: the binary tarballs of Percona Server
// record "./obj/sql/../../../percona-server-8.4.11-12/sql/sql_parse.cc" (likewise mysql-8.4.6/, mariadb-11.8.10/).
var treeDir = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.+]*(?:-[A-Za-z][A-Za-z0-9_.+]*)*-[0-9][^/]*/`)

// cleanSource turns "./obj/sql/../storage/innobase/../../../storage/innobase/buf/buf0buf.cc" into
// "storage/innobase/buf/buf0buf.cc", relative to the source tree; absolute paths (system headers) stay absolute.
func cleanSource(f string) string {
	c := path.Clean(f)
	for strings.HasPrefix(c, "../") {
		c = c[3:]
	}
	if c != f || strings.HasPrefix(f, "./") { // only for paths relative to the build directory
		c = treeDir.ReplaceAllString(c, "")
	}
	return c
}
