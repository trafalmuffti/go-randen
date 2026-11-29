# go-randen

`go-randen` is a Go port of Google's [Randen](https://github.com/google/randen)
pseudorandom number generator, packaged as a drop-in random source for the
standard library's `math/rand`. Randen runs a reduced-round, cryptographically
strong Feistel permutation built from AES round functions over a 256-byte
sponge, which gives it markedly better statistical quality than the usual linear
generators while staying fast thanks to hardware AES. The performance-critical
pieces are written in amd64 Go assembly (`hw_amd64.s`): the AES round uses the
`AESENC` (AES-NI) instruction, and CPU feature detection uses `CPUID`. A portable
pure-Go AES round is included as a fallback so the package builds and produces
identical output on every architecture; the bundled test vectors, taken from the
reference C++ implementation, pass on both the hardware and software paths. A
`*randen.Randen` implements `math/rand.Source64`, so it plugs straight into
`rand.New`, and also offers `Uint32`, `Seed`, and an `io.Reader`-style `Read`.

By default the generator's 136 Feistel sub-round keys are reseeded from fresh
CPU entropy using the `RDSEED` instruction (also driven from the assembly file),
giving every generator an independent, unpredictable output stream. When `RDSEED`
is unavailable — or when you explicitly ask for compatibility mode — the port
falls back to the reference "nothing up my sleeve" round keys derived from the
digits of pi, in which case the output is fully deterministic and byte-for-byte
compatible with the upstream Randen implementations. Construct a generator with
`randen.New(compat bool)`: pass `false` for hardware-seeded keys with a
compatibility fallback, or `true` (equivalently `randen.NewCompat()`) to force
the reference keys.

```go
import (
	"math/rand"

	randen "github.com/trafalmuffti/go-randen"
)

// Hardware-seeded keys when RDSEED is available, reference keys otherwise.
rng := rand.New(randen.New(false))
n := rng.Intn(100)

// Deterministic, reference-compatible stream.
det := randen.NewCompat()
v := det.Uint64()
```
