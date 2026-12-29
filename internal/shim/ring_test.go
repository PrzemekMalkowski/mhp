package shim

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrzemekMalkowski/mhp/internal/track"
)

// TestRingHeader: sizes in the ring's header come from the target and must not lead outside the mapping.
func TestRingHeader(t *testing.T) {
	const slot = track.SlotSize
	for _, tc := range []struct {
		mapped, slotSz, nslots uint64
		ok                     bool
	}{
		{hdrSize + 8*slot, slot, 8, true},
		{hdrSize + 8*slot, slot, 9, false},
		{hdrSize + 8*slot, slot, 0, false},
		{hdrSize + 8*slot, 0, 8, false},
		{hdrSize + 8*slot, slot, math.MaxUint64/slot + 1, false}, // nslots*slot wraps around
		{100, slot, 1, false},
	} {
		if got := layoutOK(tc.mapped, tc.slotSz, tc.nslots); got != tc.ok {
			t.Errorf("layoutOK(%d, %d, %d) = %v", tc.mapped, tc.slotSz, tc.nslots, got)
		}
	}
	mem := make([]byte, 100)
	for _, tc := range [][3]uint64{{0, 100, 100}, {90, 10, 10}, {90, 11, 0}, {101, 0, 0}, {10, math.MaxUint64 - 5, 0}} {
		if got := len(aux(mem, tc[0], tc[1])); got != int(tc[2]) {
			t.Errorf("aux(%d, %d): %d bytes", tc[0], tc[1], got)
		}
	}
}

// TestRingPlanted: a link or a foreign file at the ring's path is replaced, not written through; a ring of the same
// process before exec is reused (same inode).
func TestRingPlanted(t *testing.T) {
	lib, _ := filepath.Abs("../../bin/libmhp.so")
	if _, err := os.Stat(lib); err != nil {
		t.Skip("build libmhp first: make -C shim")
	}
	dir := t.TempDir()
	run := func(plant string) string {
		// the shell plants something at the path of its own pid, then execs a program with libmhp preloaded
		cmd := exec.Command("sh", "-c", plant+`; export LD_PRELOAD="$LIB"; exec cat /dev/null`)
		cmd.Env = append(os.Environ(), "MHP_DIR="+dir, "LIB="+lib, "LD_PRELOAD=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", plant, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("precious"), 0o600)
	for _, plant := range []string{`ln -s "$MHP_DIR/victim" "$MHP_DIR/mhp.$$"`, `ln "$MHP_DIR/victim" "$MHP_DIR/mhp.$$"`,
		`echo x > "$MHP_DIR/mhp.$$"; chmod 666 "$MHP_DIR/mhp.$$"`, `mkfifo "$MHP_DIR/mhp.$$"`} {
		run(plant)
		if b, _ := os.ReadFile(victim); string(b) != "precious" {
			t.Fatalf("%s: the file behind the link was overwritten (%d bytes)", plant, len(b))
		}
		rings, _ := filepath.Glob(dir + "/mhp.*")
		if len(rings) != 1 {
			t.Fatalf("%s: rings %v", plant, rings)
		}
		if st, err := os.Lstat(rings[0]); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 || st.Size() < hdrSize {
			t.Errorf("%s: ring %v %v", plant, st, err)
		}
		os.Remove(rings[0])
	}
	before := run(`(umask 077; : > "$MHP_DIR/mhp.$$"); ls -i "$MHP_DIR/mhp.$$"`)
	rings, _ := filepath.Glob(dir + "/mhp.*")
	after, _ := exec.Command("ls", "-i", rings[0]).Output()
	if before != strings.TrimSpace(string(after)) {
		t.Errorf("own ring not reused: %q, then %q", before, after)
	}
}
