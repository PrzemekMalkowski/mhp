package mongostat

import (
	"context"
	"os"
	"strconv"
	"testing"
)

// TestLive polls a running mongod (MHP_MONGO_PID) once: a manual check, skipped otherwise.
func TestLive(t *testing.T) {
	pid, _ := strconv.Atoi(os.Getenv("MHP_MONGO_PID"))
	if pid == 0 {
		t.Skip("MHP_MONGO_PID not set")
	}
	s := &Source{PID: pid, URI: os.Getenv("MHP_MONGO_URI")}
	if err := s.parseURI(); err != nil {
		t.Fatal(err)
	}
	if err := s.dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("addr %s", s.addr)
	s.warnings = s.allocWarnings()
	st, h, ar, err := s.poll()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("total %d areas %v", st.Total, st.ByArea)
	t.Logf("heap %+v", *h)
	if ar != nil {
		t.Logf("caches %+v", *ar.TC)
	}
	for tid, th := range st.Threads {
		t.Logf("tid %d: %+v", tid, th)
	}
}
