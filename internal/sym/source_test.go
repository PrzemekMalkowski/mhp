package sym

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Overloads and template instances share one frame name (names drop parameter and template types). Source must
// answer from the functions actually seen under the name, and list all of them when several were, instead of
// picking whichever the symbol table listed first.
func TestSourceOverloads(t *testing.T) {
	if _, err := exec.LookPath("llvm-symbolizer"); err != nil {
		t.Skip("no llvm-symbolizer")
	}
	cxx, err := exec.LookPath("c++")
	if err != nil {
		t.Skip("no C++ compiler")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "ov.cc")
	code := "namespace ns {\n" +
		"struct Xml {}; struct Json {};\n" +
		"template <class F> struct Fmt { static int apply(int a); };\n" + // line 3
		"template <> int Fmt<Xml>::apply(int a) { return a + 1; }\n" + // line 4
		"template <> int Fmt<Json>::apply(int a) { return a + 2; }\n" + // line 5
		"int esc(int a) { return a * 2; }\n" + // line 6
		"int esc(double a) { return (int)a * 3; }\n" + // line 7
		"}\n" +
		"int main(int c, char **) { return ns::Fmt<ns::Xml>::apply(c) + ns::Fmt<ns::Json>::apply(c) + ns::esc(c) + ns::esc(1.5); }\n"
	if err := os.WriteFile(src, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "ov")
	if out, err := exec.Command(cxx, "-g", "-O0", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	s := &Symbolizer{objs: map[string]*object{}, cache: map[uint64]string{}, static: true}
	o := s.load(bin)
	s.objs[bin] = o
	at := map[string]fnAt{}
	for _, sy := range o.syms {
		at[sy.name] = fnAt{file: o.file, object: bin, addr: sy.addr}
	}
	xml, json := at["_ZN2ns3FmtINS_3XmlEE5applyEi"], at["_ZN2ns3FmtINS_4JsonEE5applyEi"]
	if xml.addr == 0 || json.addr == 0 {
		t.Fatalf("specialisations not found in %v", at)
	}
	const name = "ns::Fmt::apply"
	if p := pretty("_ZN2ns3FmtINS_4JsonEE5applyEi"); p != name {
		t.Fatalf("pretty = %q, want %q", p, name)
	}
	// only the JSON one was seen: its own definition, nothing else
	s.seen = map[string]map[fnAt]bool{name: {json: true}}
	if l, ok := s.Source(name); !ok || l.Line != 5 || len(l.Also) != 0 {
		t.Fatalf("seen JSON only: got %+v %v, want line 5 alone", l, ok)
	}
	// both seen: both listed, and the cached answer is redone because another function showed up
	s.seen[name][xml] = true
	l, ok := s.Source(name)
	if !ok || l.Line != 4 || len(l.Also) != 1 || l.Also[0].Line != 5 {
		t.Fatalf("both seen: got %+v %v, want line 4 and also line 5", l, ok)
	}
	// a name never seen here (typed by hand): every function with that name, from the symbol table
	l, ok = s.Source("ns::esc")
	if !ok || l.Line != 6 || len(l.Also) != 1 || l.Also[0].Line != 7 {
		t.Fatalf("not seen: got %+v %v, want lines 6 and 7", l, ok)
	}
}
