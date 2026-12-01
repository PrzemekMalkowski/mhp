# Changelog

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
