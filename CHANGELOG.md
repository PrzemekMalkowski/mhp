# Changelog

## 0.2.4 (2026-12-29)

### Changed
- **Offline copies** of long recordings are up to 5 times smaller (4 hours with 8.4M timeline records: 57.6 -> 11.2 MB;
  an hour with 2.2M: 18.2 -> 5.3 MB; short ones 20-45 %), and the big ones open faster. The timeline and the view history are now stored by
  column before the zstd compression. Copies made with earlier versions still open as before.

### Fixed
- With jemalloc preloaded under libmhp, over-aligned C++ allocations (`operator new` with an alignment) were counted
  twice, because jemalloc's operator calls `aligned_alloc`, which libmhp samples too. Allocated bytes and rates were too high for
  those stacks; live memory was right.

### Security
- libmhp no longer writes through a link or a foreign file planted at its ring's path (`/dev/shm/mhp.PID`). A local
  user who guessed the pid could have had a mysqld started as root overwrite another file, where the kernel's
  `fs.protected_symlinks` is off. Peak copies in `-peak-dir` are created as new files for the same reason.
- mhp checks the sizes in the ring's header and in MongoDB replies, and refuses SCRAM iteration counts outside
  4096-10,000,000: a damaged or hostile one could crash or stall mhp.
- `github.com/klauspost/compress` 1.20.5 (GO-2026-6865: a panic while compressing, reachable when writing an offline copy).
- The UI cannot be framed by other sites, and sends `X-Content-Type-Options: nosniff`.

## 0.2.3 (2026-12-08)

### New
- **NUMA** (`-numa auto|on|off`; auto turns it on when the machine has more than one node). The Overview gets a NUMA
  panel. Each row is a node:
  - memory used and free;
  - the process's resident memory on it (`numa_maps`, read with `smaps`) and its cgroup's (`memory.numa_stat`);
  - threads running on it and their CPU use;
  - local, remote and missed page allocations per second.

  The panel also shows NUMA balancing migrations for the process, its cgroup and the machine, with hinting faults and
  tiering promotions and demotions. It shows what moved over the kept history or the selected range, its highest
  rate, and the current rate. It has memory per region class and node, and a hint when most memory sits on one
  node while the threads run on others. The chart can be stacked by NUMA node.
- **Node of the traced memory per stack**: every 10 s mhp asks the kernel which node holds each sampled live allocation
  (`move_pages` without moving anything). It works with libmhp, eBPF and MongoDB's tcmalloc samples. The result shows
  in Top live stacks (a column per node and a bar; click a node's bytes to explore that node's memory) and as a node
  filter in Explore. Offline copies keep it. When the process's own per-node numbers (`numa_maps`, read with `smaps`,
  so less often on a big process) are more than 30 s older than the stacks' reading, the panel says so.
- **Chart zoom**: ctrl-drag (cmd-drag) across the Overview chart to zoom into a span; double-click to zoom out.
- **NUMA migrations on the chart**: stacked by NUMA node, the chart also shows the process's migration rate on a
  second scale.
- **jemalloc arenas**: with jemalloc under libmhp, panel 07 shows its arenas: threads, allocated (small and large),
  free space in active pages, dirty and muzzy pages waiting for their decay, resident, mapped, retained and metadata,
  and the decay times, every 30 s (`-arenas`), with the same strip, sorting and time selection as glibc's arenas.
- **tcmalloc caches (MongoDB 8.0+)**: every 30 s `serverStatus({tcmalloc: 2})`. Panel 07 shows what tcmalloc holds
  beyond what the server uses, split by where it sits (per-CPU, thread, transfer and central caches, page heap,
  metadata, rounding), and each CPU's cache with its overflows, underflows and reclaims per second, grouped by NUMA
  node. When the per-CPU caches are off (glibc's rseq, on Ubuntu 24.04 and other glibc 2.35+ systems), it says so in
  red with the fix, `GLIBC_TUNABLES=glibc.pthread.rseq=0`, and lists mongod's allocator startup warnings.
- **arm64 Linux**: mhp builds and runs on arm64 (aarch64), with release archives for it next to x86_64. `make -C bpf`
  builds the BPF objects for both architectures; `watch -inject` (and `-scan-heap`) stays x86_64 only. Building
  needs the libbpf headers (`libbpf-dev` / `libbpf-devel`), no longer bpftool.

### Changed
- Overview tables: a thin line between columns, headers of numeric columns aligned right with their values, and
  tables only as wide as their content needs. NUMA nodes have their own, more distinct colours (blue, orange, green…).

## 0.2.2 (2026-12-02)

Leak suspects, reworked after reviewing recordings of a real leak (PS-12266 / MySQL Bug #121976, a multi-valued
index UPDATE that keeps memory per table handle) on Percona Server 8.4.11, MySQL 9.7.4.1 and 26.10.0.1.

### New
- **Which table**: bytes per event also compares with the row operations on the 12 busiest user tables, from
  Performance Schema (`table_io_waits_summary_by_table`: "rows updated in db.t", read, inserted, deleted). Memory
  held per table handle now shows as, for example, ~2.8 KB per row updated in one table.
- **Performance Schema instruments** that grow steadily are listed under the stacks (e.g. `memory/innodb/memory`),
  with their own rate and bytes per event: the server's own accounting, as an independent check of the samples.
- **Overview chart**: an "allocator free" line (memory the allocator holds but nothing uses). After a release that
  does not lower RSS it shows where the memory went: glibc keeping it, or jemalloc returning it once the server
  allocates again.

### Changed
- **One leak, one row**: stacks that differ only in allocator frames, or by one helper the same caller uses for part
  of the memory, are summed into one row ("N stacks"). A helper's share counts even when it is too uneven to be a
  suspect alone; a stack that only grew never absorbs a real suspect.
- **InnoDB's `mem_heap_*` functions count as allocator frames**: suspect rows start at the code that wanted the
  memory (`row_upd_store_row` was cut off before), a click opens Explore on that function rather than on all InnoDB
  heap memory, and "hide alloc wrappers" in Explore and flame graphs hides them too.
- **A leak whose rate changes with the load** is a suspect when it grows in step with a server counter whose rate
  varied, even if a straight line over time no longer fits; the row says which counter.
- **Bytes per event**: when one counter clearly follows the growth, only counters that follow about as well are
  listed (no more `Connections` from mhp's own polls next to it); byte counters lose ties to statement counters, and
  counters that fit exactly as well as the first are marked "fits as well".
- Performance Schema is read with one query per poll for all memory instruments (per-area totals are summed from it).
- **Header** shows the monitored server next to the mode and pid ("run · PS for MySQL 8.4.11-11 · pid 4242",
  "MySQL 9.7.4", "MariaDB 11.8.10", "MongoDB 8.3.17", "PSMDB 8.3.17-5"); offline copies keep it. "mhp" in the footer links to the
  GitHub repository.

### Fixed
- A small dip right after a release (a few MiB) could be reported as the release instead of the large one before it.
- Allocator statistics were dropped from all but the last ~2 minutes of history, so recordings and offline copies
  lost them around a release.

### Documentation
- Example recording: PS-12266 on Percona Server 8.4.11 recreated with a steeper leak (~1 GB/h), showing the table,
  the Performance Schema instrument and the allocator keeping the released memory.
- All example recordings are rewrapped with the 0.2.2 page, so their headers name the server. The four older ones are
  now zstd-compressed and 25–40% smaller.
- README: Leak suspects section updated for the above.

## 0.2.1 (2026-12-01)

Changes since 0.1.8, the last published release. mhp is beta software; see the README.

### New
- **MongoDB** (mongod / mongos 8.0+, also Percona Server for MongoDB): mhp detects the server from the process and
  reads tcmalloc's own allocation samples from mongod's memory. With `watch` it switches sampling on through the
  server (`-mongo-uri`, `-mongo-sampling`) and back off when it stops. Sub-systems for WiredTiger and the server,
  a `serverStatus` cross-check, and memory not yet sampled shown as `[not sampled]`.
- **Leak suspects** panel: stacks and sub-systems whose live memory grows steadily since attach, with growth rate,
  fit (R²), freed share, memory age and bytes kept per server event (connections, commands, `Com_*` and more).
  Known bounded memory (InnoDB buffer pool, WiredTiger cache content) is set apart. Memory released all at once and
  growing again (per table handle or connection) is still caught.
- **Memory allocated before attach** (`watch -inject`, glibc, MySQL / Percona Server): `-scan-heap` (on by default)
  walks the heap at attach and attributes what was already there to Performance Schema instruments and sub-systems.

### Changed
- **Security**: the UI listens on `127.0.0.1:8080` by default (was `0.0.0.0:8080`); use `-addr 0.0.0.0:8080` or an
  SSH tunnel for remote access. Requests under unknown host names are refused (DNS rebinding guard; `-allow-host`
  adds names), state-changing POSTs need an `X-MHP` header (cross-site request guard), and passwords, tokens and
  URI credentials in the server's command line are shown as `***`.
- **Offline copies** are 1.5-2.5 MB smaller on our test recordings and load faster: the data is zstd-compressed
  instead of gzip, and the embedded WebAssembly no longer contains Go's net/http (zstd, 1.7 MB instead of 2.9 MB).
  A loading overlay shows progress while a large copy opens. Copies made with earlier versions still open as before.

### Documentation
- README: beta notice, badges, MongoDB and Leak suspects sections, a two-minute intro video and a YouTube showcase.
- Example recordings: a Percona Server for MongoDB 8.3 leak (upstream SERVER-135020).
