package perf

import "encoding/binary"

// arm64 perf_regs: X0..X29, LR (30), SP (31), PC (32).
const regMask = 1<<30 | 1<<31 | 1<<32

// leafRA is a frameless leaf's return address: still in the link register.
func leafRA(regs []byte, _ uint64) uint64 {
	if len(regs) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(regs)
}
