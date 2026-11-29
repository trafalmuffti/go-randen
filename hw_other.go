//go:build !amd64

package randen

// On non-amd64 targets there is no hardware AES round or RDSEED support, so the
// portable software AES round is always used and the round keys fall back to
// the reference constants.

func aesencAsm(dst, key *block) { panic("randen: aesencAsm called without AES-NI") }

func supportsAESNI() bool { return false }

func supportsRDSEED() bool { return false }

func rdseed64() (uint64, bool) { return 0, false }
