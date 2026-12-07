//go:build !arm64

package perf

// x86-64 perf_regs: AX BX CX DX SI DI BP (6) SP (7) IP (8) ...
const regMask = 1<<6 | 1<<7 | 1<<8

// leafRA is a frameless leaf's return address: on top of the stack ([sp], from the stack dump).
func leafRA(_ []byte, top uint64) uint64 { return top }
