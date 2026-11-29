package randen

import "encoding/binary"

// Randen is a Randen pseudorandom number generator. It implements
// math/rand.Source and math/rand.Source64, and additionally exposes Uint32 and
// an io.Reader-style Read for raw random bytes.
//
// A Randen must not be used concurrently from multiple goroutines without
// external synchronisation.
type Randen struct {
	// state is the current sponge.
	state state
	// keys is the (converted) Feistel sub-round key schedule.
	keys *[roundKeysLen]block
	// cursor is the index of the next unconsumed byte of the state. It is at
	// least capacityBytes, and may reach stateBytes, in which case a generate
	// is required before more bytes can be consumed.
	cursor int
	// hardwareKeys reports whether the round keys were seeded from RDSEED.
	hardwareKeys bool
}

// rdseedRetries bounds how many times we re-issue RDSEED before giving up on a
// single 64-bit read. RDSEED legitimately reports "not ready" when the on-chip
// conditioner is momentarily drained (far more often than RDRAND), so Intel
// recommends retrying generously before falling back; a failure here just means
// the default reference keys are used instead.
const rdseedRetries = 1024

// New returns a Randen generator ready for use.
//
// When compat is false and the CPU supports the RDSEED instruction, the round
// keys are freshly seeded from hardware entropy, giving an unpredictable,
// independent output stream. When compat is true, or when RDSEED is
// unavailable, the reference pi-derived round keys are used instead; in that
// case the output is fully deterministic and byte-for-byte compatible with the
// upstream Randen implementations.
func New(compat bool) *Randen {
	r := &Randen{
		keys: defaultKeys,
		// Mark the state as fully consumed so the initial all-zero sponge is
		// never exposed; the first read forces a generate.
		cursor: stateBytes,
	}
	if !compat {
		if keys, ok := seedKeysFromHardware(); ok {
			r.keys = keys
			r.hardwareKeys = true
		}
	}
	return r
}

// NewCompat is shorthand for New(true): a generator using the reference round
// keys, whose output reproduces the upstream Randen test vectors.
func NewCompat() *Randen { return New(true) }

// UsesHardwareKeys reports whether this generator's round keys were seeded from
// the RDSEED instruction rather than the default reference constants.
func (r *Randen) UsesHardwareKeys() bool { return r.hardwareKeys }

// HasRDSEED reports whether the current CPU supports the RDSEED instruction.
func HasRDSEED() bool { return supportsRDSEED() }

// HasAESNI reports whether the current CPU supports the AES-NI instructions
// used for the hardware-accelerated permutation. When false, a portable
// software AES round is used and results are unchanged.
func HasAESNI() bool { return haveAESNI }

// seedKeysFromHardware reads a full round-key schedule from RDSEED. It returns
// ok == false if RDSEED is unavailable or fails to produce entropy, in which
// case the caller should fall back to the default keys.
func seedKeysFromHardware() (*[roundKeysLen]block, bool) {
	if !supportsRDSEED() {
		return nil, false
	}
	var keys [roundKeysLen]block
	for i := range keys {
		lo, ok := rdseedRetry()
		if !ok {
			return nil, false
		}
		hi, ok := rdseedRetry()
		if !ok {
			return nil, false
		}
		binary.LittleEndian.PutUint64(keys[i][0:8], lo)
		binary.LittleEndian.PutUint64(keys[i][8:16], hi)
	}
	return &keys, true
}

func rdseedRetry() (uint64, bool) {
	for i := 0; i < rdseedRetries; i++ {
		if v, ok := rdseed64(); ok {
			return v, true
		}
	}
	return 0, false
}

// refill runs a generate and resets the cursor past the inaccessible capacity.
func (r *Randen) refill() {
	generate(&r.state, r.keys)
	r.cursor = capacityBytes
}

// readWord returns the little-endian word of the given size at the current
// cursor, advancing the cursor and refilling the sponge as needed. size must be
// 4 or 8.
func (r *Randen) readWord(size int) uint64 {
	if r.cursor > stateBytes-size {
		r.refill()
	}
	// Round the cursor up to the next multiple of size so we can treat the
	// sponge as an array of words. This discards a few bytes when the cursor
	// is unaligned, but avoids ever splitting a word across two generations.
	index := (r.cursor + size - 1) / size
	r.cursor = (index + 1) * size
	o := index * size
	blk := o / blockBytes
	off := o % blockBytes
	if size == 8 {
		return binary.LittleEndian.Uint64(r.state[blk][off : off+8])
	}
	return uint64(binary.LittleEndian.Uint32(r.state[blk][off : off+4]))
}

// Uint64 returns a uniformly distributed random 64-bit value. It satisfies
// math/rand.Source64.
func (r *Randen) Uint64() uint64 { return r.readWord(8) }

// Uint32 returns a uniformly distributed random 32-bit value.
func (r *Randen) Uint32() uint32 { return uint32(r.readWord(4)) }

// Int63 returns a non-negative pseudo-random 63-bit integer. It satisfies
// math/rand.Source.
func (r *Randen) Int63() int64 { return int64(r.Uint64() >> 1) }

// Seed reinitialises the generator, folding the given seed into the sponge.
// After Seed the output is deterministic given the seed and the current round
// keys. It satisfies math/rand.Source.
func (r *Randen) Seed(seed int64) {
	r.state = state{}
	r.cursor = stateBytes
	var s [seedLen]block
	binary.LittleEndian.PutUint64(s[0][0:8], uint64(seed))
	absorb(&r.state, &s)
}

// Read fills p with random bytes, always returning len(p) and a nil error. It
// lets a *Randen be used as an io.Reader.
func (r *Randen) Read(p []byte) (int, error) {
	i := 0
	for i < len(p) {
		if r.cursor >= stateBytes {
			r.refill()
		}
		// Flatten the current sponge and copy out as much as is available or
		// as much as is still needed, whichever is less.
		n := len(p) - i
		if avail := stateBytes - r.cursor; n > avail {
			n = avail
		}
		for j := 0; j < n; j++ {
			o := r.cursor + j
			p[i+j] = r.state[o/blockBytes][o%blockBytes]
		}
		r.cursor += n
		i += n
	}
	return len(p), nil
}
