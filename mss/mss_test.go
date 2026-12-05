package mss

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"
)

func seedOf(name string) [32]byte {
	return sha256.Sum256([]byte("pq-simple test: " + name))
}

func TestSignVerify(t *testing.T) {
	s, err := NewSignerFromSeed(seedOf("basic"), 3)
	if err != nil {
		t.Fatalf("NewSignerFromSeed: %v", err)
	}
	msg := []byte("alice pays bob 10 coins")
	sig, err := s.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != SigSize+3*N {
		t.Fatalf("signature size = %d, want %d", len(sig), SigSize+3*N)
	}
	if !Verify(s.PublicKey(), msg, sig) {
		t.Fatal("valid signature did not verify")
	}
}

func TestManySignaturesOneRoot(t *testing.T) {
	const height = 3 // 8 leaves
	s, err := NewSignerFromSeed(seedOf("many"), height)
	if err != nil {
		t.Fatalf("NewSignerFromSeed: %v", err)
	}
	root := s.PublicKey()
	for i := 0; i < 1<<height; i++ {
		msg := []byte(fmt.Sprintf("transaction %d", i))
		sig, err := s.Sign(msg)
		if err != nil {
			t.Fatalf("Sign %d: %v", i, err)
		}
		if got := binary.BigEndian.Uint32(sig[:4]); got != uint32(i) {
			t.Fatalf("signature %d used leaf %d", i, got)
		}
		if !Verify(root, msg, sig) {
			t.Fatalf("signature %d did not verify", i)
		}
	}
	if s.Remaining() != 0 {
		t.Fatalf("Remaining = %d after exhausting the tree", s.Remaining())
	}
	if _, err := s.Sign([]byte("one too many")); err != ErrExhausted {
		t.Fatalf("error after exhaustion = %v, want ErrExhausted", err)
	}
}

func TestTamperingFails(t *testing.T) {
	s, _ := NewSignerFromSeed(seedOf("tamper"), 3)
	msg := []byte("pay bob 10")
	sig, _ := s.Sign(msg)
	root := s.PublicKey()

	if Verify(root, []byte("pay bob 11"), sig) {
		t.Fatal("signature verified for a modified message")
	}
	for _, i := range []int{0, 4, 100, len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 0x01
		if Verify(root, msg, bad) {
			t.Fatalf("modified byte %d verified", i)
		}
	}
	if Verify(root, msg, sig[:len(sig)-1]) {
		t.Fatal("truncated signature verified")
	}
}

func TestWrongRootAndIndex(t *testing.T) {
	a, _ := NewSignerFromSeed(seedOf("a"), 3)
	b, _ := NewSignerFromSeed(seedOf("b"), 3)
	msg := []byte("cross root")
	sig, _ := a.Sign(msg)
	if Verify(b.PublicKey(), msg, sig) {
		t.Fatal("signature from key A verified under root B")
	}

	bad := bytes.Clone(sig)
	binary.BigEndian.PutUint32(bad[:4], 1) // leaf 0 was used
	if Verify(a.PublicKey(), msg, bad) {
		t.Fatal("signature verified with a falsified leaf index")
	}
}

func TestDeterministic(t *testing.T) {
	seed := seedOf("det")
	a, _ := NewSignerFromSeed(seed, 2)
	b, _ := NewSignerFromSeed(seed, 2)
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("same seed produced different roots")
	}
	sigA, _ := a.Sign([]byte("same"))
	sigB, _ := b.Sign([]byte("same"))
	if !bytes.Equal(sigA, sigB) {
		t.Fatal("same seed produced different signatures")
	}
}

func TestHeightBounds(t *testing.T) {
	if _, err := NewSigner(0); err == nil {
		t.Fatal("height 0 accepted")
	}
	if _, err := NewSigner(MaxHeight + 1); err == nil {
		t.Fatal("height above MaxHeight accepted")
	}
}

func TestSignatureSizes(t *testing.T) {
	cases := []struct {
		height int
		want   int
	}{{4, 2276}, {10, 2468}}
	for _, c := range cases {
		if got := SigSize + c.height*N; got != c.want {
			t.Fatalf("h=%d signature size = %d, want %d", c.height, got, c.want)
		}
	}
}
