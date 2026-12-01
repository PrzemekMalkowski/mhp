package heapscan

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Names maps Performance Schema memory keys to instrument names ("memory/innodb/buf_buf_pool"). Key n is entry n-1
// of the server's memory_class_array, a static array of PFS_memory_class whose name is stored inline; the array's
// address comes from the debug symbols (memory_class_array is local, renamed by LTO) or, without them, from the
// exported memory_class_max next to it. The element size and the name's offset in it differ between versions:
// they are found from where the "memory/" names repeat.
type Names map[uint32]string

// ReadNames reads the instrument names from the running server pid. debugDirs are searched for the build-id debug
// file of its executable.
func ReadNames(pid int, debugDirs []string) (Names, string, error) {
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	f, err := elf.Open(exe)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	base, err := loadBase(pid, f)
	if err != nil {
		return nil, "", err
	}
	var arr, max uint64
	how := ""
	look := func(syms []elf.Symbol, from string) {
		for _, s := range syms {
			switch {
			case s.Name == "memory_class_max" && max == 0:
				max = s.Value
			case arr == 0 && (s.Name == "memory_class_array" || strings.HasPrefix(s.Name, "_ZL18memory_class_array")):
				arr = s.Value
				how = from
			}
		}
	}
	if id := buildID(f); len(id) > 2 {
		for _, dir := range debugDirs {
			if df, err := elf.Open(filepath.Join(dir, ".build-id", id[:2], id[2:]+".debug")); err == nil {
				syms, _ := df.Symbols()
				df.Close()
				look(syms, "debug symbols")
				if arr != 0 {
					break
				}
			}
		}
	}
	if arr == 0 {
		syms, _ := f.Symbols()
		look(syms, ".symtab")
	}
	if max == 0 {
		syms, _ := f.DynamicSymbols()
		look(syms, ".dynsym")
	}
	m, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, "", err
	}
	defer m.Close()
	u64 := func(a uint64) uint64 {
		var b [8]byte
		if _, err := m.ReadAt(b[:], int64(a)); err != nil {
			return 0
		}
		return binary.LittleEndian.Uint64(b[:])
	}
	n := uint64(0)
	if max != 0 {
		n = u64(base + max)
	}
	if n == 0 || n > 1<<16 {
		n = 4096
	}
	try := func(sym uint64) Names {
		p := u64(base + sym)
		if p == 0 {
			return nil
		}
		return readArray(m, p, int(n))
	}
	if arr != 0 {
		if nm := try(arr); nm != nil {
			return nm, how, nil
		}
	}
	if max != 0 { // no symbol for the array: it is a neighbour of memory_class_max in the builds seen so far
		for _, d := range []int64{-8, 8} {
			if nm := try(uint64(int64(max) + d)); nm != nil {
				return nm, "next to memory_class_max", nil
			}
		}
	}
	return nil, "", errors.New("Performance Schema memory instrument names not found (no memory_class_array symbol: install the server's debug symbols)")
}

// readArray reads n PFS_memory_class entries at p; nil when p does not hold such an array.
func readArray(m *os.File, p uint64, n int) Names {
	head := make([]byte, 64<<10)
	if k, _ := m.ReadAt(head, int64(p)); k < 4096 {
		return nil
	}
	pat := []byte("memory/")
	o0 := bytes.Index(head, pat)
	if o0 < 0 || o0 > 16<<10 {
		return nil
	}
	o1 := bytes.Index(head[o0+1:], pat)
	if o1 < 0 {
		return nil
	}
	stride := o1 + 1
	if o0+2*stride+len(pat) > len(head) || !bytes.HasPrefix(head[o0+2*stride:], pat) || stride < 64 || stride > 8192 {
		return nil
	}
	o0 %= stride // the first entries may be unused
	buf := make([]byte, n*stride)
	k, _ := m.ReadAt(buf, int64(p))
	out := Names{}
	for i := 0; (i+1)*stride <= k; i++ {
		e := buf[i*stride+o0:]
		if !bytes.HasPrefix(e, pat) {
			continue // a slot not registered (yet)
		}
		if j := bytes.IndexByte(e[:min(len(e), 256)], 0); j > 0 {
			out[uint32(i+1)] = string(e[:j])
		}
	}
	if len(out) < 10 {
		return nil
	}
	return out
}

// loadBase is where the executable is loaded (0 unless it is position-independent).
func loadBase(pid int, f *elf.File) (uint64, error) {
	if f.Type != elf.ET_DYN {
		return 0, nil
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return 0, err
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	mf, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, err
	}
	defer mf.Close()
	sc := bufio.NewScanner(mf)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 6 || strings.TrimSuffix(strings.Join(fl[5:], " "), " (deleted)") != exe {
			continue
		}
		if off, _ := strconv.ParseUint(fl[2], 16, 64); off != 0 {
			continue
		}
		lo, _, _ := strings.Cut(fl[0], "-")
		a, _ := strconv.ParseUint(lo, 16, 64)
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Off == 0 {
				return a - p.Vaddr&^0xfff, nil
			}
		}
		return a, nil
	}
	return 0, fmt.Errorf("%s is not mapped by pid %d", exe, pid)
}

func buildID(f *elf.File) string {
	sec := f.Section(".note.gnu.build-id")
	if sec == nil {
		return ""
	}
	b, err := sec.Data()
	if err != nil || len(b) < 16 {
		return ""
	}
	namesz := binary.LittleEndian.Uint32(b[0:])
	descsz := binary.LittleEndian.Uint32(b[4:])
	off := 12 + (namesz+3)&^3
	if int(off+descsz) > len(b) {
		return ""
	}
	return hex.EncodeToString(b[off : off+descsz])
}
