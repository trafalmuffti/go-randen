//go:build amd64

#include "textflag.h"

// func aesencAsm(dst, key *block)
// Computes *dst = AESENC(*dst, *key).
TEXT ·aesencAsm(SB), NOSPLIT, $0-16
	MOVQ  dst+0(FP), AX
	MOVQ  key+8(FP), BX
	MOVOU (AX), X0
	MOVOU (BX), X1
	AESENC X1, X0        // X0 = AESENC(X0, X1)
	MOVOU X0, (AX)
	RET

// func supportsAESNI() bool
// CPUID leaf 1: AES-NI is ECX bit 25.
TEXT ·supportsAESNI(SB), NOSPLIT, $0-1
	MOVL $1, AX
	MOVL $0, CX
	CPUID
	SHRL $25, CX
	ANDL $1, CX
	MOVB CX, ret+0(FP)
	RET

// func supportsRDSEED() bool
// CPUID leaf 7, sub-leaf 0: RDSEED is EBX bit 18.
TEXT ·supportsRDSEED(SB), NOSPLIT, $0-1
	MOVL $7, AX
	MOVL $0, CX
	CPUID
	SHRL $18, BX
	ANDL $1, BX
	MOVB BX, ret+0(FP)
	RET

// func rdseed64() (value uint64, ok bool)
// RDSEED sets CF=1 on success, CF=0 when no entropy was available.
TEXT ·rdseed64(SB), NOSPLIT, $0-9
	RDSEEDQ AX
	JCC     rdseed_fail
	MOVQ    AX, value+0(FP)
	MOVB    $1, ok+8(FP)
	RET
rdseed_fail:
	MOVQ $0, value+0(FP)
	MOVB $0, ok+8(FP)
	RET
