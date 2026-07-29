package randen

import (
	"math/rand"
	"testing"
)

// wantU64 are the reference next_u64 outputs of an unseeded (compat) Randen,
// generated from the upstream C++ implementation.
var wantU64 = []uint64{
	0xdda9f47cd90410ee, 0xc3c14f134e433977, 0xf0b780f545c72912, 0x887bf3087fd8ca10,
	0x30ec63baff3c6d59, 0x15dbb1d37696599f, 0x02808a316f49a54c, 0xb29f73606f7f20a6,
	0x9cbf605e3fd9de8a, 0x3b8feaf9d5c8e50e, 0xd8b2ffd356301ed5, 0xc970ae1a78183bbb,
	0xcdfd8d76eb8f9a19, 0xf4b327fe0fc73c37, 0xd5af05dd3eff9556, 0xc3a506eb91420c9d,
	0x7023920e0d6bfe8c, 0x48db1bb78f83c4a1, 0xed1ef4c26b87b840, 0x58d3575834956d42,
	0x497cabf3431154fc, 0x8eef32a23e0b2df3, 0xd88b5749f090e5ea, 0x4e24370570029a8b,
	0x78fcec2cbb6342f5, 0xc651a582a970692f, 0x352ee4ad1816afe3, 0x463cb745612f55db,
	0x811ef0821c3de851, 0x026ff374c101da7e, 0xa0660379992d58fc, 0x6f7e616704c4fa59,
	0x915f3445685da798,
}

func TestNextU64Vectors(t *testing.T) {
	r := NewCompat()
	for i, want := range wantU64 {
		if got := r.Uint64(); got != want {
			t.Fatalf("Uint64 #%d = %#016x, want %#016x", i, got, want)
		}
	}
}

var wantU32 = []uint32{
	0xd90410ee, 0xdda9f47c, 0x4e433977, 0xc3c14f13, 0x45c72912, 0xf0b780f5, 0x7fd8ca10, 0x887bf308,
	0xff3c6d59, 0x30ec63ba, 0x7696599f, 0x15dbb1d3, 0x6f49a54c, 0x02808a31, 0x6f7f20a6, 0xb29f7360,
	0x3fd9de8a, 0x9cbf605e, 0xd5c8e50e, 0x3b8feaf9, 0x56301ed5, 0xd8b2ffd3, 0x78183bbb, 0xc970ae1a,
	0xeb8f9a19, 0xcdfd8d76, 0x0fc73c37, 0xf4b327fe, 0x3eff9556, 0xd5af05dd, 0x91420c9d, 0xc3a506eb,
	0x0d6bfe8c, 0x7023920e, 0x8f83c4a1, 0x48db1bb7, 0x6b87b840, 0xed1ef4c2, 0x34956d42, 0x58d35758,
	0x431154fc, 0x497cabf3, 0x3e0b2df3, 0x8eef32a2, 0xf090e5ea, 0xd88b5749, 0x70029a8b, 0x4e243705,
	0xbb6342f5, 0x78fcec2c, 0xa970692f, 0xc651a582, 0x1816afe3, 0x352ee4ad, 0x612f55db, 0x463cb745,
	0x1c3de851, 0x811ef082, 0xc101da7e, 0x026ff374, 0x992d58fc, 0xa0660379, 0x04c4fa59, 0x6f7e6167,
	0x685da798,
}

func TestNextU32Vectors(t *testing.T) {
	r := NewCompat()
	for i, want := range wantU32 {
		if got := r.Uint32(); got != want {
			t.Fatalf("Uint32 #%d = %#08x, want %#08x", i, got, want)
		}
	}
}

func TestReadVectors(t *testing.T) {
	seq1 := make([]byte, 37)
	seq2 := make([]byte, 151)
	seq3 := make([]byte, 233)
	r := NewCompat()
	mustRead(t, r, seq1)
	mustRead(t, r, seq2)
	mustRead(t, r, seq3)
	if seq1[36] != 186 {
		t.Errorf("seq1[36] = %d, want 186", seq1[36])
	}
	if seq2[150] != 112 {
		t.Errorf("seq2[150] = %d, want 112", seq2[150])
	}
	if seq3[232] != 24 {
		t.Errorf("seq3[232] = %d, want 24", seq3[232])
	}
}

func mustRead(t *testing.T, r *Randen, p []byte) {
	t.Helper()
	n, err := r.Read(p)
	if err != nil || n != len(p) {
		t.Fatalf("Read = %d, %v; want %d, nil", n, err, len(p))
	}
}

// TestSoftwareMatchesHardware ensures the portable AES round produces the same
// stream as the AES-NI path (when the latter is available).
func TestSoftwareMatchesHardware(t *testing.T) {
	if !haveAESNI {
		t.Skip("AES-NI not available; only the software path is exercised")
	}
	defer func() { haveAESNI = true }()

	haveAESNI = true
	hw := NewCompat()
	haveAESNI = false
	sw := NewCompat()

	for i := 0; i < 100; i++ {
		if h, s := hw.Uint64(), sw.Uint64(); h != s {
			t.Fatalf("mismatch at %d: hw=%#016x sw=%#016x", i, h, s)
		}
	}
}

// TestSourceInterface verifies a *Randen works as a math/rand source.
func TestSourceInterface(t *testing.T) {
	var _ rand.Source = NewCompat()
	var _ rand.Source64 = NewCompat()

	rng := rand.New(NewCompat())
	seen := map[int]bool{}
	for i := 0; i < 1000; i++ {
		v := rng.Intn(100)
		if v < 0 || v >= 100 {
			t.Fatalf("Intn(100) out of range: %d", v)
		}
		seen[v] = true
	}
	if len(seen) < 90 {
		t.Errorf("expected wide spread, only saw %d distinct values", len(seen))
	}
}

func TestSeedDeterministic(t *testing.T) {
	a := NewCompat()
	b := NewCompat()
	a.Seed(12345)
	b.Seed(12345)
	for i := 0; i < 16; i++ {
		if a.Uint64() != b.Uint64() {
			t.Fatalf("seeded generators diverged at %d", i)
		}
	}
	c := NewCompat()
	c.Seed(54321)
	same := true
	a2 := NewCompat()
	a2.Seed(12345)
	for i := 0; i < 16; i++ {
		if a2.Uint64() != c.Uint64() {
			same = false
			break
		}
	}
	if same {
		t.Error("different seeds produced identical streams")
	}
}

func BenchmarkUint64(b *testing.B) {
	r := New(false)
	b.SetBytes(8)
	for i := 0; i < b.N; i++ {
		_ = r.Uint64()
	}
}
