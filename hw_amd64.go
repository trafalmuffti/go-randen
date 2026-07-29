//go:build amd64

package randen

// aesencAsm computes *dst = AESENC(*dst, *key) using the AES-NI instruction.
//
//go:noescape
func aesencAsm(dst, key *block)

// supportsAESNI reports whether the CPU supports the AES-NI instruction set
// (CPUID leaf 1, ECX bit 25).
func supportsAESNI() bool

// supportsRDSEED reports whether the CPU supports the RDSEED instruction
// (CPUID leaf 7 sub-leaf 0, EBX bit 18).
func supportsRDSEED() bool

// rdseed64 returns a 64-bit value from the RDSEED instruction. ok is false when
// the hardware entropy source was not ready.
//
//go:noescape
func rdseed64() (value uint64, ok bool)
