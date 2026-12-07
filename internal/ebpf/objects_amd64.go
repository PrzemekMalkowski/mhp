//go:build amd64

// The BPF objects for x86-64, built by `make -C bpf` (both architectures on either machine).

package ebpf

import _ "embed"

//go:embed memtrace_amd64.bpf.o
var object []byte

// legacyObject is the same tracer for kernels without session uprobes (before 6.13, e.g. RHEL 9): every
// malloc-family call runs an entry and a return probe.
//
//go:embed memtrace_legacy_amd64.bpf.o
var legacyObject []byte

//go:embed faults_amd64.bpf.o
var faultsObject []byte
