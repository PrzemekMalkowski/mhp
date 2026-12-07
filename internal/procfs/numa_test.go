package procfs

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeNUMA builds a two-node machine and a process 42 with two threads, in /proc and /sys trees under dir.
func fakeNUMA(t *testing.T, dir string, hit0, other1, migrated, thrMig int64) {
	sys, proc := filepath.Join(dir, "sys"), filepath.Join(dir, "proc")
	write(t, sys+"/devices/system/node/online", "0-1\n")
	for _, n := range []struct{ id, cpus, dist, free string }{{"0", "0-3", "10 21", "1000"}, {"1", "4-7", "21 10", "3000"}} {
		d := sys + "/devices/system/node/node" + n.id
		write(t, d+"/cpulist", n.cpus+"\n")
		write(t, d+"/distance", n.dist+"\n")
		write(t, d+"/meminfo", "Node "+n.id+" MemTotal:       8000 kB\nNode "+n.id+" MemFree:        "+n.free+" kB\nNode "+n.id+" FilePages:      500 kB\nNode "+n.id+" AnonPages:      2000 kB\n")
	}
	write(t, sys+"/devices/system/node/node0/numastat", "numa_hit "+itoa(hit0)+"\nnuma_miss 0\nnuma_foreign 0\ninterleave_hit 0\nlocal_node "+itoa(hit0)+"\nother_node 0\n")
	write(t, sys+"/devices/system/node/node1/numastat", "numa_hit 0\nnuma_miss 0\nnuma_foreign 0\ninterleave_hit 0\nlocal_node 0\nother_node "+itoa(other1)+"\n")
	write(t, proc+"/vmstat", "nr_free_pages 1\nnuma_hint_faults 10\nnuma_hint_faults_local 5\nnuma_pages_migrated "+itoa(migrated)+"\npgmigrate_success "+itoa(migrated)+"\npgmigrate_fail 0\n")
	write(t, proc+"/sys/kernel/numa_balancing", "1\n")
	write(t, proc+"/42/cgroup", "0::/system.slice/mysqld.service\n")
	write(t, sys+"/fs/cgroup/system.slice/mysqld.service/memory.numa_stat", "anon N0=4096 N1=8192\nfile N0=100 N1=0\nkernel_stack N0=5 N1=5\n")
	write(t, sys+"/fs/cgroup/system.slice/mysqld.service/memory.stat", "anon 12288\nnuma_pages_migrated "+itoa(migrated)+"\n")
	write(t, proc+"/42/task/42/sched", "mysqld (42, #threads: 2)\n---\nnuma_pages_migrated                          :                    "+itoa(thrMig)+"\nnuma_preferred_nid                           :                    1\n")
	write(t, proc+"/42/task/43/sched", "x\nnuma_pages_migrated : 0\nnuma_preferred_nid : -1\n")
	write(t, proc+"/42/numa_maps", "55aa000 default heap anon=3 dirty=3 N0=1 N1=2 kernelpagesize_kB=4\n"+
		"7f00000 default anon=512 dirty=512 N1=512 kernelpagesize_kB=4\n"+
		"7f10000 default file=/usr/lib/libc.so.6 mapped=4 N0=4 kernelpagesize_kB=4\n"+
		"7f20000 default file=/tmp/ib0\\040(deleted) dirty=2 N0=2 kernelpagesize_kB=4\n"+
		"7f30000 default\n")
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestReadNUMA(t *testing.T) {
	dir := t.TempDir()
	s := New(42, 0, 0)
	s.root, s.numa.sysRoot = filepath.Join(dir, "proc"), filepath.Join(dir, "sys")
	t0 := time.Unix(1000, 0)
	fakeNUMA(t, dir, 100, 0, 0, 10)
	s.readNUMAMaps()
	n := s.readNUMA(t0)
	if len(n.Nodes) != 2 || n.Nodes[1].CPUs != "4-7" || n.Nodes[1].Free != 3000*1024 || n.Nodes[0].Anon != 2000*1024 || n.Nodes[0].Distance[1] != 21 {
		t.Fatalf("nodes %+v", n.Nodes)
	}
	if n.Balancing != 1 || n.Preferred != 1 || n.Nodes[0].Hit != 0 {
		t.Fatalf("first reading %+v", n)
	}
	if n.Cgroup != "/system.slice/mysqld.service" || n.CgroupNodes[0] != 4196 || n.CgroupNodes[1] != 8192 {
		t.Fatalf("cgroup %q %v", n.Cgroup, n.CgroupNodes)
	}
	if n.Proc[0] != 7*4096 || n.Proc[1] != 514*4096 || n.ProcRegions["anon-mmap"][1] != 512*4096 || n.ProcRegions["heap(brk)"][0] != 4096 ||
		n.ProcRegions["file: code & libs"][0] != 4*4096 || n.ProcRegions["file: deleted (temp)"][0] != 2*4096 {
		t.Fatalf("numa_maps %v %v", n.Proc, n.ProcRegions)
	}
	// 2 s later: 200 more local pages on node 0, 50 remote ones on node 1, 30 migrated (system and cgroup)
	fakeNUMA(t, dir, 300, 50, 30, 10)
	n = s.readNUMA(t0.Add(2 * time.Second))
	ps := float64(pageSize)
	if n.Nodes[0].Hit != 100*ps || n.Nodes[0].Local != 100*ps || n.Nodes[1].Other != 25*ps || n.Sys.Migrated != 15*ps || n.CgroupMigrated != 15*ps {
		t.Fatalf("rates %+v %+v cgroup %v", n.Nodes, n.Sys, n.CgroupMigrated)
	}
	// threads are read every 10 s: thread 42 migrated 100 pages more; then it exits and its count stays in the sum
	fakeNUMA(t, dir, 300, 50, 30, 110)
	n = s.readNUMA(t0.Add(10 * time.Second))
	if n.ProcMigrated != 10*ps {
		t.Fatalf("process migrated %v, want %v", n.ProcMigrated, 10*ps)
	}
	os.RemoveAll(filepath.Join(dir, "proc/42/task/42"))
	n = s.readNUMA(t0.Add(20 * time.Second))
	if n.ProcMigrated != 0 {
		t.Fatalf("after the thread exited: %v", n.ProcMigrated)
	}
	if c := CPUNodes(n.Nodes); c[5] != 1 || c[0] != 0 {
		t.Fatalf("cpu nodes %v", c)
	}
}

func TestParseList(t *testing.T) {
	if l := parseList("0-2,5,8-9"); len(l) != 6 || l[3] != 5 || l[5] != 9 {
		t.Fatal(l)
	}
}
