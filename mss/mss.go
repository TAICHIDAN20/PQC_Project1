// Package mss implements a Merkle signature scheme (MSS) built on Winternitz
// one-time signatures (W-OTS), from scratch and with the Go standard library
// only.
//
// A W-OTS key is 67 hash chains. Signing a 256-bit digest means revealing each
// chain a number of steps given by the digest's base-16 digits (plus a checksum).
// Because every signature reveals part of the chain, a key can be used only once.
// MSS turns 2^h one-time keys into a single 32-byte public key: a Merkle tree
// whose leaves are the W-OTS public keys. A signature is the leaf index, the
// W-OTS signature, and the h sibling hashes on the path to the root.
package mss

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	// W is the Winternitz digit base: each digit is one base-16 value.
	W = 16
	// N is the hash size in bytes.
	N = 32
	// Len1 is the number of message digits (256 bits / 4 bits).
	Len1 = 64
	// Len2 is the number of checksum digits; the checksum is at most 960.
	Len2 = 3
	// Len is the number of hash chains.
	Len = Len1 + Len2
	// MaxSteps is the largest number of steps in a chain.
	MaxSteps = W - 1
	// WOTSSize is the size of a W-OTS signature: 67 * 32 = 2144 bytes.
	WOTSSize = Len * N
	// SigSize is the fixed part of an MSS signature: the 4-byte leaf index
	// plus the W-OTS signature. Add 32*h for the authentication path.
	SigSize = 4 + WOTSSize
	// MinHeight and MaxHeight bound the tree. Height 12 already means 4096 keys.
	MinHeight = 1
	MaxHeight = 12
)

// Domain-separation prefixes keep hashes for different purposes distinct.
var (
	domainChain = []byte{0x01}
	domainPRF   = []byte{0x02}
	domainMsg   = []byte{0x03}
	domainLeaf  = []byte("PQBC/leaf")
	domainNode  = []byte("PQBC/node")
)

// Errors returned by the package.
var (
	// ErrExhausted means every one-time leaf has been used.
	ErrExhausted = errors.New("mss: all one-time leaves used")
	// ErrBadHeight means the tree height is out of range.
	ErrBadHeight = fmt.Errorf("mss: height must be between %d and %d", MinHeight, MaxHeight)
	// ErrBadSignature means a signature has the wrong length.
	ErrBadSignature = errors.New("mss: malformed signature")
)

// Signer is a stateful MSS signer. Leaf indices are handed out in order and are
// never reused; Sign returns ErrExhausted after 2^h signatures.
type Signer struct {
	mu     sync.Mutex
	seed   [32]byte
	height uint32
	next   uint32
	root   [32]byte
	tree   [][][32]byte // tree[0] = leaves, tree[height] = root
}

// NewSigner creates a signer with a random master seed.
func NewSigner(height uint32) (*Signer, error) {
	if err := checkHeight(height); err != nil {
		return nil, err
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("mss: randomness: %w", err)
	}
	return NewSignerFromSeed(seed, height)
}

// NewSignerFromSeed rebuilds a signer deterministically: one 32-byte seed
// regenerates the whole tree, which makes backups and tests trivial.
func NewSignerFromSeed(seed [32]byte, height uint32) (*Signer, error) {
	if err := checkHeight(height); err != nil {
		return nil, err
	}
	tree, root := buildTree(seed, height)
	return &Signer{seed: seed, height: height, root: root, tree: tree}, nil
}

func checkHeight(height uint32) error {
	if height < MinHeight || height > MaxHeight {
		return fmt.Errorf("%w (got %d)", ErrBadHeight, height)
	}
	return nil
}

// buildTree computes all 2^h leaves and the internal nodes above them.
func buildTree(seed [32]byte, height uint32) ([][][32]byte, [32]byte) {
	n := uint32(1) << height
	levels := make([][][32]byte, height+1)
	levels[0] = make([][32]byte, n)
	for i := uint32(0); i < n; i++ {
		levels[0][i] = leafHash(wotsPublic(seed, i))
	}
	for level := uint32(0); level < height; level++ {
		parents := make([][32]byte, len(levels[level])/2)
		for i := range parents {
			parents[i] = nodeHash(levels[level][2*i], levels[level][2*i+1])
		}
		levels[level+1] = parents
	}
	return levels, levels[height][0]
}

// leafHash commits to a W-OTS public key.
func leafHash(pk [Len][N]byte) [32]byte {
	h := sha256.New()
	h.Write(domainLeaf)
	for i := 0; i < Len; i++ {
		h.Write(pk[i][:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// nodeHash combines two children.
func nodeHash(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	h := sha256.New()
	h.Write(domainNode)
	h.Write(buf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// PublicKey returns the 32-byte Merkle root, which is also the chain address.
func (s *Signer) PublicKey() []byte {
	out := make([]byte, N)
	copy(out, s.root[:])
	return out
}

// Height returns the tree height.
func (s *Signer) Height() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.height
}

// NextIndex returns the leaf that the next signature will use.
func (s *Signer) NextIndex() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// Remaining returns how many signatures are left.
func (s *Signer) Remaining() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint32(1)<<s.height - s.next
}

// Sign signs msg with the next unused leaf.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	sig, _, err := s.SignWithIndex(msg)
	return sig, err
}

// SignWithIndex signs msg and also returns the consumed leaf index, so a wallet
// can store the same index in its transaction.
func (s *Signer) SignWithIndex(msg []byte) ([]byte, uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.next >= uint32(1)<<s.height {
		return nil, 0, ErrExhausted
	}
	idx := s.next
	s.next++

	wsig := wotsSign(s.seed, idx, msg)
	sig := make([]byte, SigSize+int(s.height)*N)
	binary.BigEndian.PutUint32(sig[:4], idx)
	copy(sig[4:], wsig)
	off := 4 + len(wsig)
	for l := uint32(0); l < s.height; l++ {
		sibling := (idx >> l) ^ 1
		copy(sig[off:], s.tree[l][sibling][:])
		off += N
	}
	return sig, idx, nil
}

// Verify reports whether sig is a valid MSS signature over msg under root. The
// tree height follows from the signature length, which is unambiguous.
func Verify(root, msg, sig []byte) bool {
	if len(root) != N {
		return false
	}
	body := len(sig) - 4 - WOTSSize
	if body < MinHeight*N || body%N != 0 {
		return false
	}
	height := body / N
	if height > MaxHeight {
		return false
	}
	idx := binary.BigEndian.Uint32(sig[:4])
	if uint64(idx) >= uint64(1)<<uint(height) {
		return false
	}
	pk, err := wotsRecover(msg, sig[4:4+WOTSSize])
	if err != nil {
		return false
	}
	node := leafHash(pk)
	path := sig[4+WOTSSize:]
	for l := 0; l < height; l++ {
		var sibling [N]byte
		copy(sibling[:], path[l*N:(l+1)*N])
		if (idx>>uint(l))&1 == 0 {
			node = nodeHash(node, sibling)
		} else {
			node = nodeHash(sibling, node)
		}
	}
	var r [N]byte
	copy(r[:], root)
	return node == r
}

// ---------------------------------------------------------------------------
// W-OTS
// ---------------------------------------------------------------------------

// secretAt derives chain i of leaf `index`: HMAC-SHA256(seed, 0x02 || index || i).
func secretAt(seed [32]byte, index uint32, i int) [N]byte {
	var msg [7]byte
	msg[0] = domainPRF[0]
	binary.BigEndian.PutUint32(msg[1:5], index)
	binary.BigEndian.PutUint16(msg[5:7], uint16(i))
	mac := hmac.New(sha256.New, seed[:])
	mac.Write(msg[:])
	var out [N]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// chainStep is one domain-separated SHA-256 step.
func chainStep(x [N]byte) [N]byte {
	var buf [N + 1]byte
	buf[0] = domainChain[0]
	copy(buf[1:], x[:])
	return sha256.Sum256(buf[:])
}

// chainN applies n steps.
func chainN(x [N]byte, n int) [N]byte {
	for i := 0; i < n; i++ {
		x = chainStep(x)
	}
	return x
}

// digest hashes a message to the 256 bits that W-OTS signs.
func digest(msg []byte) [32]byte {
	h := sha256.New()
	h.Write(domainMsg)
	h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// digits splits a digest into 64 message digits plus 3 checksum digits.
func digits(d [32]byte) [Len]byte {
	var out [Len]byte
	for i := 0; i < 32; i++ {
		out[2*i] = d[i] >> 4
		out[2*i+1] = d[i] & 0x0f
	}
	sum := 0
	for i := 0; i < Len1; i++ {
		sum += MaxSteps - int(out[i])
	}
	out[Len1] = byte(sum>>8) & 0x0f
	out[Len1+1] = byte(sum>>4) & 0x0f
	out[Len1+2] = byte(sum) & 0x0f
	return out
}

// wotsPublic computes the W-OTS public key of one leaf.
func wotsPublic(seed [32]byte, index uint32) [Len][N]byte {
	var pk [Len][N]byte
	for i := 0; i < Len; i++ {
		pk[i] = chainN(secretAt(seed, index, i), MaxSteps)
	}
	return pk
}

// wotsSign reveals each chain at its digit.
func wotsSign(seed [32]byte, index uint32, msg []byte) []byte {
	d := digits(digest(msg))
	out := make([]byte, WOTSSize)
	for i := 0; i < Len; i++ {
		v := chainN(secretAt(seed, index, i), int(d[i]))
		copy(out[i*N:(i+1)*N], v[:])
	}
	return out
}

// wotsRecover rebuilds the public key implied by a signature.
func wotsRecover(msg, sig []byte) ([Len][N]byte, error) {
	var pk [Len][N]byte
	if len(sig) != WOTSSize {
		return pk, ErrBadSignature
	}
	d := digits(digest(msg))
	for i := 0; i < Len; i++ {
		var v [N]byte
		copy(v[:], sig[i*N:(i+1)*N])
		pk[i] = chainN(v, MaxSteps-int(d[i]))
	}
	return pk, nil
}
