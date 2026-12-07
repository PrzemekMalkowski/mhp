//go:build arm64

// The BPF objects for arm64, built by `make -C bpf` (both architectures on either machine).

package ebpf

import _ "embed"

//go:embed memtrace_arm64.bpf.o
var object []byte

// legacyObject is the same tracer for kernels without session uprobes (before 6.13, e.g. RHEL 9): every
// malloc-family call runs an entry and a return probe.
//
//go:embed memtrace_legacy_arm64.bpf.o
var legacyObject []byte

//go:embed faults_arm64.bpf.o
var faultsObject []byte
