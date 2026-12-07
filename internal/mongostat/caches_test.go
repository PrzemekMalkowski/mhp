package mongostat

import (
	"testing"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/mongo"
)

func cpuDoc(used, over int64) mongo.M {
	return mongo.M{"used_bytes": used, "allocated": int64(2 * used), "capacity": int64(64 << 20), "overflows": over, "underflows": int64(0), "reclaims": int64(1)}
}

func TestCaches(t *testing.T) {
	s := &Source{warnings: []string{"rseq"}}
	r := mongo.M{"tcmalloc": mongo.M{
		"usingPerCPUCaches": true, "maxPerCPUCacheSizeBytes": int64(64 << 20),
		"generic":  mongo.M{"bytes_in_use_by_app": int64(1000), "physical_memory_used": int64(1500)},
		"tcmalloc": mongo.M{"total_bytes_held": int64(500), "cpu_free": int64(30), "transfer_cache_free": int64(5), "sharded_transfer_cache_free": int64(2), "cpuCache": mongo.M{"1": cpuDoc(20, 10), "0": cpuDoc(10, 0)}},
	}}
	a := s.caches(r, time.Millisecond)
	if a == nil || a.Allocator != "tcmalloc" || a.TC == nil {
		t.Fatalf("got %+v", a)
	}
	c := a.TC
	if !c.PerCPU || c.Held != 500 || c.InUse != 1000 || c.TransferFree != 7 || len(c.CPUs) != 2 || c.CPUs[0].CPU != 0 || c.CPUs[1].Used != 20 || len(c.Warnings) != 1 {
		t.Fatalf("caches %+v", *c)
	}
	if c.CPUs[1].Overflow != 0 {
		t.Fatal("rate in the first reading")
	}
	// a second reading 10 s later: per-second rates
	s.prevCPUT = s.prevCPUT.Add(-10 * time.Second)
	r.Path("tcmalloc", "tcmalloc", "cpuCache").(mongo.M)["1"] = cpuDoc(20, 60)
	c = s.caches(r, time.Millisecond).TC
	if o := c.CPUs[1].Overflow; o < 4.9 || o > 5.1 {
		t.Fatalf("overflow rate %v, want 5/s", o)
	}
	// mongod before 8.0 (gperftools): no verbosity-2 section
	if s.caches(mongo.M{"tcmalloc": mongo.M{"generic": mongo.M{}}}, 0) != nil {
		t.Fatal("caches without usingPerCPUCaches")
	}
}
