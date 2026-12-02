// Package mongostat is mhp's MongoDB counterpart of the Performance Schema cross-check: it polls mongod's
// serverStatus for what the server says it holds (tcmalloc's allocated bytes and free lists, WiredTiger's cache)
// and $currentOp for who each connection thread serves. It also switches tcmalloc's allocation sampling on
// (heapProfilingSampleIntervalBytes, a runtime server parameter, 0 = off by default) for the tcsample tracer, and
// back off when mhp stops.
package mongostat

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/model"
	"github.com/PrzemekMalkowski/mhp/internal/mongo"
)

// Ask prompts for a user and password; ok false: none given.
type Ask func(ctx context.Context, why string) (user, password string, ok bool)

// Source polls serverStatus.
type Source struct {
	PID      int
	URI      string // -mongo-uri: mongodb://[user[:password]@]host[:port]/[?authSource=db], or a socket path; "" = find it
	Interval time.Duration
	Ask      Ask
	// SampleBytes > 0: switch tcmalloc sampling on at this interval when it is off, and off again on Restore.
	SampleBytes int64
	// Totals, when set, gets tcmalloc's allocated bytes and WiredTiger's cache size at every poll.
	Totals func(allocated, wtCache int64)
	// Sampling is called once sampling is known: the interval in effect, and whether mhp switched it on.
	Sampling func(rate int64, byMhp bool)

	addr, authDB, user, pass string
	c                        *mongo.Client
	mu                       sync.Mutex
	restore                  bool // mhp set the sampling interval: put it back to 0 on Restore
	Version                  string
	PSMDBVersion             string // buildInfo.psmdbVersion: set on Percona Server for MongoDB ("8.3.17-5")
}

func (s *Source) parseURI() error {
	if s.URI == "" {
		return nil
	}
	if strings.HasPrefix(s.URI, "/") || !strings.Contains(s.URI, "://") {
		s.addr = s.URI
		return nil
	}
	uri, sock := s.URI, ""
	if rest, ok := strings.CutPrefix(uri, "mongodb://"); ok { // a socket host: mongodb://%2Ftmp%2Fmongodb-27017.sock
		at := strings.LastIndex(rest[:strings.IndexAny(rest+"/", "/?")], "@") + 1
		end := at + strings.IndexAny(rest[at:]+"/", "/?")
		if h := rest[at:end]; strings.HasPrefix(strings.ToLower(h), "%2f") {
			sock, _ = url.PathUnescape(h)
			uri = "mongodb://" + rest[:at] + "socket" + rest[end:]
		}
	}
	u, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("-mongo-uri: %v", err)
	}
	if u.Scheme != "mongodb" {
		return fmt.Errorf("-mongo-uri: scheme %q: only mongodb:// (one host) is supported", u.Scheme)
	}
	s.addr = u.Host
	if sock != "" {
		s.addr = sock
	} else if !strings.Contains(s.addr, ":") {
		s.addr += ":27017"
	}
	if u.User != nil {
		s.user = u.User.Username()
		s.pass, _ = u.User.Password()
	}
	s.authDB = u.Query().Get("authSource")
	if s.authDB == "" {
		s.authDB = "admin"
		if db := strings.Trim(u.Path, "/"); db != "" {
			s.authDB = db
		}
	}
	return nil
}

// Addr finds where mongod pid listens: its Unix socket (/tmp/mongodb-PORT.sock by default) reached through
// /proc/PID/root when it runs in another mount namespace, else its first TCP port on loopback.
func Addr(pid int) string {
	inodes := map[string]bool{}
	fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	for _, fd := range fds {
		if l, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name())); err == nil {
			if in, ok := strings.CutPrefix(l, "socket:["); ok {
				inodes[strings.TrimSuffix(in, "]")] = true
			}
		}
	}
	if f, err := os.Open(fmt.Sprintf("/proc/%d/net/unix", pid)); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 8 || !inodes[fl[6]] {
				continue
			}
			flags, _ := strconv.ParseUint(fl[3], 16, 32)
			path := strings.Join(fl[7:], " ")
			if flags&0x10000 == 0 || !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, ".sock") {
				continue
			}
			f.Close()
			if mine, err := os.Stat(path); err == nil {
				if theirs, err := os.Stat(fmt.Sprintf("/proc/%d/root%s", pid, path)); err == nil && os.SameFile(mine, theirs) {
					return path
				}
			}
			return fmt.Sprintf("/proc/%d/root%s", pid, path)
		}
		f.Close()
	}
	for _, n := range []string{"tcp", "tcp6"} {
		f, err := os.Open(fmt.Sprintf("/proc/%d/net/%s", pid, n))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 || fl[3] != "0A" || !inodes[fl[9]] { // listening
				continue
			}
			_, port, _ := strings.Cut(fl[1], ":")
			p, _ := strconv.ParseUint(port, 16, 16)
			f.Close()
			return fmt.Sprintf("127.0.0.1:%d", p) // mongod listens on loopback unless bindIp excludes it
		}
		f.Close()
	}
	return ""
}

func (s *Source) dial(ctx context.Context) error {
	if s.c != nil {
		return nil
	}
	if s.addr == "" {
		if s.addr = Addr(s.PID); s.addr == "" {
			return errors.New("cannot find where mongod listens (give -mongo-uri)")
		}
		log.Printf("MongoDB cross-check: connecting to %s", s.addr)
	}
	for tries := 0; ; tries++ {
		c, err := mongo.Dial(s.addr, 10*time.Second)
		if err != nil {
			return err
		}
		if s.user != "" {
			err = c.Authenticate(s.authDB, s.user, s.pass)
		}
		if err == nil {
			_, err = c.RunCommand("admin", mongo.D{{Key: "getParameter", Val: 1}, {Key: "heapProfilingSampleIntervalBytes", Val: 1}})
		}
		if err == nil {
			s.c = c
			return nil
		}
		c.Close()
		if !mongo.IsAuthError(err) && !strings.Contains(err.Error(), "Authentication failed") {
			return err
		}
		if s.Ask == nil || tries >= 3 {
			return fmt.Errorf("%w: %v", errDenied, err)
		}
		user, pass, ok := s.Ask(ctx, err.Error())
		if !ok {
			s.Ask = nil
			return fmt.Errorf("%w: %v", errDenied, err)
		}
		s.user, s.pass = user, pass
		if s.authDB == "" {
			s.authDB = "admin"
		}
	}
}

var errDenied = errors.New("access denied")

func (s *Source) run(cmd mongo.D) (mongo.M, error) {
	r, err := s.c.RunCommand("admin", cmd)
	if err != nil {
		if _, ok := err.(*mongo.CommandError); !ok { // connection broken: dial again next time
			s.c.Close()
			s.c = nil
		}
	}
	return r, err
}

// setup reads the version and switches sampling on.
func (s *Source) setup() {
	if r, err := s.run(mongo.D{{Key: "buildInfo", Val: 1}}); err == nil {
		s.Version, _ = r["version"].(string)
		s.PSMDBVersion, _ = r["psmdbVersion"].(string) // Percona Server for MongoDB only
	}
	r, err := s.run(mongo.D{{Key: "getParameter", Val: 1}, {Key: "heapProfilingSampleIntervalBytes", Val: 1}})
	if err != nil {
		log.Printf("MongoDB: cannot read heapProfilingSampleIntervalBytes: %v", err)
		return
	}
	rate := mongo.Int(r["heapProfilingSampleIntervalBytes"])
	if rate != 0 || s.SampleBytes <= 0 {
		if rate != 0 {
			log.Printf("MongoDB %s: tcmalloc sampling is on already (heapProfilingSampleIntervalBytes=%d): left as it is", s.Version, rate)
		}
		if s.Sampling != nil {
			s.Sampling(rate, false)
		}
		return
	}
	want := max(s.SampleBytes, 10000) // mongod's minimum
	if _, err := s.run(mongo.D{{Key: "setParameter", Val: 1}, {Key: "heapProfilingSampleIntervalBytes", Val: want}}); err != nil {
		log.Printf("MongoDB: cannot switch tcmalloc sampling on (setParameter heapProfilingSampleIntervalBytes=%d): %v; "+
			"no allocation stacks until it is on", want, err)
		return
	}
	s.mu.Lock()
	s.restore = true
	s.mu.Unlock()
	log.Printf("MongoDB %s: tcmalloc sampling switched on (heapProfilingSampleIntervalBytes=%d, was 0); set back to 0 when mhp stops", s.Version, want)
	if s.Sampling != nil {
		s.Sampling(want, true)
	}
}

// Restore switches sampling off again if mhp switched it on. The samples of allocations still live stay in
// tcmalloc's list (a few hundred bytes each) until they are freed.
func (s *Source) Restore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.restore {
		return
	}
	s.restore = false
	c, err := mongo.Dial(s.addr, 5*time.Second)
	if err == nil {
		defer c.Close()
		if s.user != "" {
			err = c.Authenticate(s.authDB, s.user, s.pass)
		}
	}
	if err == nil {
		_, err = c.RunCommand("admin", mongo.D{{Key: "setParameter", Val: 1}, {Key: "heapProfilingSampleIntervalBytes", Val: 0}})
	}
	if err != nil {
		log.Printf("MongoDB: could not switch tcmalloc sampling off again: %v (run db.adminCommand({setParameter: 1, heapProfilingSampleIntervalBytes: 0}))", err)
		return
	}
	log.Print("MongoDB: tcmalloc sampling switched off again (heapProfilingSampleIntervalBytes=0)")
}

// Poll reads serverStatus once.
func (s *Source) poll() (*model.PFSStats, *model.HeapStats, error) {
	t0 := time.Now()
	r, err := s.run(mongo.D{{Key: "serverStatus", Val: 1}, {Key: "metrics", Val: 0}, {Key: "locks", Val: 0}, {Key: "tcmalloc", Val: 1}})
	if err != nil {
		return nil, nil, err
	}
	cost := time.Since(t0)
	n := func(keys ...string) int64 { return mongo.Int(r.Path(keys...)) }
	alloc := n("tcmalloc", "generic", "current_allocated_bytes")
	wt := n("wiredTiger", "cache", "bytes currently in the cache")
	st := &model.PFSStats{Source: "mongodb", Total: alloc, ByArea: map[string]int64{}, Threads: map[int]model.PFSThread{}}
	if r.Path("wiredTiger") != nil {
		st.ByArea["WiredTiger cache"] = wt
		st.ByArea["WiredTiger cache, dirty"] = n("wiredTiger", "cache", "tracked dirty bytes in the cache")
		st.ByArea["WiredTiger cache, configured maximum"] = n("wiredTiger", "cache", "maximum bytes configured")
	}
	st.ByArea["tcmalloc allocated, not WiredTiger cache"] = alloc - wt
	st.MemoryUsed = n("mem", "resident") << 20
	st.Counters = counters(r)
	var h *model.HeapStats
	if tc := mongo.Doc(r["tcmalloc"]); tc != nil {
		t := func(k string) int64 { return mongo.Int(tc.Path("tcmalloc", k)) }
		h = &model.HeapStats{Allocator: "tcmalloc", Via: "serverStatus", InUse: alloc, CostNs: cost.Nanoseconds(),
			HeapSize: n("tcmalloc", "generic", "heap_size"), PageHeapFree: t("pageheap_free_bytes"), Unmapped: t("pageheap_unmapped_bytes"),
			CentralFree: t("central_cache_free"), TransferFree: t("transfer_cache_free") + t("sharded_transfer_cache_free"),
			ThreadFree: t("thread_cache_free"), CPUFree: t("cpu_free"), Metadata: t("metadata_bytes")}
		h.Free = h.PageHeapFree + h.CentralFree + h.TransferFree + h.ThreadFree + h.CPUFree
	}
	if s.Totals != nil && alloc > 0 {
		s.Totals(alloc, wt)
	}
	s.threads(st)
	return st, h, nil
}

// counterPaths are the serverStatus counters a growing stack is compared with (leak report: bytes per event).
var counterPaths = [][]string{
	{"connections", "totalCreated"}, {"network", "numRequests"}, {"network", "bytesIn"},
	{"opcounters", "insert"}, {"opcounters", "query"}, {"opcounters", "update"}, {"opcounters", "delete"},
	{"opcounters", "getmore"}, {"opcounters", "command"},
	{"opcountersRepl", "insert"}, {"opcountersRepl", "update"}, {"opcountersRepl", "delete"},
	{"transactions", "totalStarted"},
}

func counters(r mongo.M) map[string]int64 {
	c := map[string]int64{}
	for _, p := range counterPaths {
		if v := r.Path(p...); v != nil {
			c[strings.Join(p, ".")] = mongo.Int(v)
		}
	}
	return c
}

// threads names each connection thread after its $currentOp entry: mongod names a connection's thread "connN",
// the entry's desc.
func (s *Source) threads(st *model.PFSStats) {
	r, err := s.run(mongo.D{{Key: "aggregate", Val: 1}, {Key: "pipeline", Val: mongo.A{mongo.D{{Key: "$currentOp", Val: mongo.D{
		{Key: "allUsers", Val: true}, {Key: "idleConnections", Val: true}, {Key: "localOps", Val: true}}}}}},
		{Key: "cursor", Val: mongo.D{{Key: "batchSize", Val: 10000}}}})
	if err != nil {
		return
	}
	batch, _ := r.Path("cursor", "firstBatch").(mongo.A)
	byDesc := map[string]mongo.M{}
	for _, o := range batch {
		if d := mongo.Doc(o); d != nil {
			if desc, _ := d["desc"].(string); desc != "" {
				byDesc[truncComm(desc)] = d
			}
		}
	}
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/comm", s.PID))
	for _, p := range tasks {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		d := byDesc[strings.TrimSpace(string(b))]
		if d == nil {
			continue
		}
		tid, _ := strconv.Atoi(filepath.Base(filepath.Dir(p)))
		th := model.PFSThread{Name: d["desc"].(string), ConnID: mongo.Int(d["connectionId"])}
		if us, _ := d["effectiveUsers"].(mongo.A); len(us) > 0 {
			th.User, _ = mongo.Doc(us[0])["user"].(string)
		}
		op, _ := d["op"].(string)
		if c := mongo.Doc(d["command"]); c != nil && op != "none" {
			if k := mongo.FirstKey(c); k != "" {
				op = k // the command's name
			}
		}
		if ns, _ := d["ns"].(string); ns != "" && op != "none" {
			op += " " + ns
		}
		if active, _ := d["active"].(bool); !active && (op == "none" || op == "") {
			op = "idle"
		}
		th.Command = op
		st.Threads[tid] = th
	}
}

func truncComm(s string) string {
	if len(s) > 15 {
		return s[:15]
	}
	return s
}

func (s *Source) Run(ctx context.Context, out chan<- model.Tick) error {
	if err := s.parseURI(); err != nil {
		log.Print(err)
		<-ctx.Done()
		return nil
	}
	every := s.Interval
	if every == 0 {
		every = 5 * time.Second
	}
	ready, failing, denied := false, false, false
	for {
		err := s.dial(ctx)
		if err == nil && !ready {
			ready = true
			s.setup()
		}
		if err == nil {
			var st *model.PFSStats
			var h *model.HeapStats
			if st, h, err = s.poll(); err == nil {
				if failing {
					log.Print("MongoDB cross-check connected")
				}
				failing = false
				select {
				case out <- model.Tick{T: time.Now(), PFS: st, Heap: h}:
				case <-ctx.Done():
					return nil
				}
			}
		}
		if err != nil {
			if errors.Is(err, errDenied) {
				if !denied {
					log.Printf("MongoDB cross-check: %v\n  give a user with -mongo-uri mongodb://USER@HOST:PORT/?authSource=admin (asked for the password on a terminal), "+
						"or switch sampling on yourself: db.adminCommand({setParameter: 1, heapProfilingSampleIntervalBytes: 262144})", err)
				}
				denied = true
				<-ctx.Done()
				return nil
			}
			if !failing {
				log.Printf("MongoDB cross-check unavailable (will retry): %v", err)
			}
			failing = true
			if s.URI == "" {
				s.addr = "" // look again: a server just started opens its socket late
			}
		}
		select {
		case <-time.After(every):
		case <-ctx.Done():
			return nil
		}
	}
}
