# Changelog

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
