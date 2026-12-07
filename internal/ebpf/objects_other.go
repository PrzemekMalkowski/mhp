//go:build !amd64 && !arm64

package ebpf

// No BPF objects for this architecture: the eBPF tracer and fault sampler report errNoObject.
var object, legacyObject, faultsObject []byte
