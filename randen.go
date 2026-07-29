// Package randen implements the Randen pseudorandom number generator as a
// drop-in random source for the standard library's math/rand package.
//
// Randen ("RANDom generator based on ENcryption") is a fast, high-quality PRNG
// designed by Google. It runs a reduced-round, cryptographically-strong Feistel
// permutation (built from AES round functions) over a 256-byte sponge, which
// gives it far better statistical properties than the usual linear generators
// while remaining cheap thanks to the AES-NI instructions. See the reference
// implementation at https://github.com/google/randen.
//
// A *Randen satisfies math/rand.Source64, so it can be handed straight to
// rand.New:
//
//	rng := rand.New(randen.New(false))
//	fmt.Println(rng.Intn(100))
//
// By default New replaces the built-in "nothing up my sleeve" round keys with
// fresh entropy read from the CPU's RDSEED instruction, which makes each
// generator's output stream independent and unpredictable. When RDSEED is
// unavailable, or when compatibility mode is requested, the reference pi-derived
// round keys are used instead, which reproduces the output of the upstream
// Randen implementations exactly.
package randen

import "encoding/binary"

const (
	// stateLen is the size of the entire sponge / state, in 128-bit blocks.
	stateLen = 16 // 256 bytes, 16x16 bytes.
	// capacity is the size of the "inner" (inaccessible) part of the sponge.
	capacity = 1 // 1x16 bytes.
	// seedLen is the size of the seed consumed by the sponge, in blocks.
	seedLen = stateLen - capacity

	feistelRounds    = 17
	feistelFunctions = 8
	roundKeysLen     = feistelRounds * feistelFunctions // 136

	blockBytes    = 16
	stateBytes    = stateLen * blockBytes // 256
	capacityBytes = capacity * blockBytes // 16
	seedBytes     = seedLen * blockBytes  // 240
)

// block is a single 128-bit lane of the sponge, stored little-endian so that
// its byte layout matches the operand of the AES round instruction.
type block = [blockBytes]byte

// state is the full Randen sponge: 16 contiguous 128-bit blocks (256 bytes).
type state = [stateLen]block

// roundKeys is the source form of the sub-round keys, each a 128-bit value
// written as {low64, high64}. See roundkeys.go for the default values.
type roundKeys = [roundKeysLen][2]uint64

// blockShuffle is the improved odd-even shuffle from "New criterion for
// diffusion property"; it permutes the sponge's blocks between Feistel rounds.
var blockShuffle = [stateLen]int{7, 2, 13, 4, 11, 8, 3, 6, 15, 0, 9, 10, 1, 14, 5, 12}

// convertKeys lays the {low64, high64} round keys out as little-endian byte
// blocks so they can be fed directly to the AES round.
func convertKeys(rk *roundKeys) *[roundKeysLen]block {
	var out [roundKeysLen]block
	for i := range rk {
		binary.LittleEndian.PutUint64(out[i][0:8], rk[i][0])
		binary.LittleEndian.PutUint64(out[i][8:16], rk[i][1])
	}
	return &out
}

// defaultKeys is the shared, converted form of the reference round keys.
var defaultKeys = convertKeys(&defaultRoundKeys)

// xorBlock computes dst ^= src over all 16 bytes.
func xorBlock(dst, src *block) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

// shuffle applies blockShuffle to the sponge in place.
func shuffle(s *state) {
	var ns state
	for i, from := range blockShuffle {
		ns[i] = s[from]
	}
	*s = ns
}

// permute applies the type-2 Generalized Feistel Network to the sponge.
//
// An adversary who can query the permutation for a chosen ciphertext cannot
// distinguish it from a truly random permutation in fewer than 2^64 queries,
// assuming the round function is a pseudorandom function.
func permute(s *state, keys *[roundKeysLen]block) {
	k := 0
	for r := 0; r < feistelRounds; r++ {
		for branch := 0; branch < feistelFunctions; branch++ {
			even := s[branch*2]
			odd := s[branch*2+1]
			// Feistel round function using two AES sub-rounds with
			// independent sub-round keys. The second sub-round uses the
			// odd lane as its key, so the Feistel XOR is "free" (folded
			// into the AES instruction).
			f := even
			aesenc(&f, &keys[k])
			k++
			aesenc(&f, &odd)
			s[branch*2+1] = f
		}
		shuffle(s)
	}
}

// generate updates the Randen sponge. Afterwards the outer portion of the
// sponge (bytes capacityBytes..stateBytes) may be consumed as PRNG output.
func generate(s *state, keys *[roundKeysLen]block) {
	prev := s[0]
	permute(s, keys)
	// Ensure backtracking resistance.
	xorBlock(&s[0], &prev)
}

// absorb folds seed material into the outer portion of the sponge.
func absorb(s *state, seed *[seedLen]block) {
	for i := range seed {
		xorBlock(&s[i+1], &seed[i])
	}
}
