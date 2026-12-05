// Package chain is a deliberately small blockchain that uses the Merkle
// signature scheme from package mss.
//
// It keeps only what the project needs to show: a canonical transaction
// encoding, a transaction Merkle root, a simple proof of work, balances, and a
// per-address set of spent one-time leaves. A second transaction from a used
// leaf is rejected at submission, inside a block, and when the whole chain is
// re-validated.
package chain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"pq-blockchain-simple/mss"
)

const (
	// AddressLen is the length of a hex-encoded 32-byte Merkle root.
	AddressLen = 64
	// MaxDifficulty caps the proof of work at 24 leading zero bits.
	MaxDifficulty = 24
	// BlockInterval is the simulated spacing between blocks, in seconds.
	BlockInterval = 10
)

// GenesisPrevHash is the all-zero previous hash of the genesis block.
var GenesisPrevHash = strings.Repeat("0", 64)

// Errors returned by the chain. Callers can classify them with errors.Is.
var (
	ErrMalformedTx         = errors.New("chain: malformed transaction")
	ErrInvalidSignature    = errors.New("chain: invalid signature")
	ErrLeafReused          = errors.New("chain: one-time leaf already used")
	ErrInsufficientBalance = errors.New("chain: insufficient balance")
	ErrLeafMismatch        = errors.New("chain: leaf index does not match signature")
	ErrBadPrevHash         = errors.New("chain: previous hash mismatch")
	ErrBadBlockHash        = errors.New("chain: block hash mismatch")
	ErrBadMerkleRoot       = errors.New("chain: transaction Merkle root mismatch")
	ErrBadPoW              = errors.New("chain: insufficient proof of work")
	ErrBadGenesis          = errors.New("chain: malformed genesis block")
)

// Transaction is a signed transfer.
//
// The signed payload is
//
//	"PQTX1" || u32(len(From)) || From || u32(len(To)) || To || i64(Amount)
//
// with big-endian integers. The leaf index is not in the payload: the MSS
// signature starts with the index and the Merkle path authenticates it, so the
// validator reads it from the signature and requires it to match LeafIndex.
type Transaction struct {
	From      string
	To        string
	Amount    int64
	LeafIndex uint32
	Signature []byte
}

// SigningBytes returns the canonical bytes that are signed.
func (t *Transaction) SigningBytes() []byte {
	buf := make([]byte, 0, 5+8+len(t.From)+len(t.To)+8)
	buf = append(buf, "PQTX1"...)
	buf = appendU32(buf, uint32(len(t.From)))
	buf = append(buf, t.From...)
	buf = appendU32(buf, uint32(len(t.To)))
	buf = append(buf, t.To...)
	buf = appendU64(buf, uint64(t.Amount))
	return buf
}

// Bytes returns the full encoding used for IDs and sizes:
// SigningBytes || u32(len(Signature)) || Signature.
func (t *Transaction) Bytes() []byte {
	body := t.SigningBytes()
	out := make([]byte, 0, len(body)+4+len(t.Signature))
	out = append(out, body...)
	out = appendU32(out, uint32(len(t.Signature)))
	return append(out, t.Signature...)
}

// ID returns the hex SHA-256 of the full transaction encoding.
func (t *Transaction) ID() string {
	sum := sha256.Sum256(t.Bytes())
	return hex.EncodeToString(sum[:])
}

// Size returns the serialized size in bytes.
func (t *Transaction) Size() int { return len(t.Bytes()) }

// ValidAddress reports whether addr is 64 hex characters (a 32-byte root).
func ValidAddress(addr string) bool {
	if len(addr) != AddressLen {
		return false
	}
	_, err := hex.DecodeString(addr)
	return err == nil
}

// TransactionRoot computes the Merkle root over a block's transactions, using
// its own domain labels and a fixed padding hash for an odd node.
func TransactionRoot(txs []*Transaction) []byte {
	if len(txs) == 0 {
		h := hashDomain("PQBC/tx/empty", nil)
		return h[:]
	}
	pad := hashDomain("PQBC/tx/pad", nil)
	level := make([][32]byte, len(txs))
	for i, tx := range txs {
		level[i] = hashDomain("PQBC/tx/leaf", tx.Bytes())
	}
	for len(level) > 1 {
		next := make([][32]byte, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := pad
			if i+1 < len(level) {
				right = level[i+1]
			}
			var pair [64]byte
			copy(pair[:32], level[i][:])
			copy(pair[32:], right[:])
			next[i/2] = hashDomain("PQBC/tx/node", pair[:])
		}
		level = next
	}
	return level[0][:]
}

// Block is one block. Difficulty is the number of leading zero bits the hash
// must have, and is part of the header so it cannot be changed silently.
type Block struct {
	Index        uint64
	Time         int64
	PrevHash     string
	MerkleRoot   string
	Difficulty   uint8
	Nonce        uint64
	Hash         string
	Transactions []*Transaction
}

// header is the exact byte string that is hashed.
func (b *Block) header() []byte {
	buf := make([]byte, 0, 6+8+8+4+64+4+64+1+8)
	buf = append(buf, "PQBLK1"...)
	buf = appendU64(buf, b.Index)
	buf = appendU64(buf, uint64(b.Time))
	buf = appendU32(buf, uint32(len(b.PrevHash)))
	buf = append(buf, b.PrevHash...)
	buf = appendU32(buf, uint32(len(b.MerkleRoot)))
	buf = append(buf, b.MerkleRoot...)
	buf = append(buf, b.Difficulty)
	buf = appendU64(buf, b.Nonce)
	return buf
}

// ComputeHash returns the hex SHA-256 of the header.
func (b *Block) ComputeHash() string {
	sum := sha256.Sum256(b.header())
	return hex.EncodeToString(sum[:])
}

// Bytes returns the full serialized block: header || u64(len(Txs)) ||
// for each transaction: u32(len) || bytes.
func (b *Block) Bytes() []byte {
	out := b.header()
	out = appendU64(out, uint64(len(b.Transactions)))
	for _, tx := range b.Transactions {
		body := tx.Bytes()
		out = appendU32(out, uint32(len(body)))
		out = append(out, body...)
	}
	return out
}

// Mine searches for a nonce meeting the difficulty target. It panics if
// difficulty exceeds MaxDifficulty, which would never terminate.
func (b *Block) Mine(difficulty uint8) {
	if difficulty > MaxDifficulty {
		panic("chain: difficulty above MaxDifficulty")
	}
	b.Difficulty = difficulty
	for !hasLeadingZeroBits(b.ComputeHash(), difficulty) {
		b.Nonce++
	}
	b.Hash = b.ComputeHash()
}

// hasLeadingZeroBits reports whether the hex hash h starts with n zero bits.
func hasLeadingZeroBits(h string, n uint8) bool {
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 32 {
		return false
	}
	full := int(n / 8)
	for i := 0; i < full; i++ {
		if raw[i] != 0 {
			return false
		}
	}
	if rem := n % 8; rem != 0 {
		if raw[full]&(0xff<<(8-rem)) != 0 {
			return false
		}
	}
	return true
}

// State holds balances and the leaves each address has already spent.
type State struct {
	Balances map[string]int64
	Used     map[string]map[uint32]bool
}

func newState() *State {
	return &State{Balances: map[string]int64{}, Used: map[string]map[uint32]bool{}}
}

func (s *State) clone() *State {
	out := newState()
	for addr, bal := range s.Balances {
		out.Balances[addr] = bal
	}
	for addr, set := range s.Used {
		cp := make(map[uint32]bool, len(set))
		for idx := range set {
			cp[idx] = true
		}
		out.Used[addr] = cp
	}
	return out
}

func (s *State) leafUsed(addr string, idx uint32) bool { return s.Used[addr][idx] }

// apply moves funds for a validated transaction and marks its leaf spent.
func (s *State) apply(tx *Transaction) error {
	if s.leafUsed(tx.From, tx.LeafIndex) {
		return fmt.Errorf("%w: %s leaf %d", ErrLeafReused, short(tx.From), tx.LeafIndex)
	}
	if s.Balances[tx.From] < tx.Amount {
		return fmt.Errorf("%w: %s has %d, needs %d", ErrInsufficientBalance, short(tx.From), s.Balances[tx.From], tx.Amount)
	}
	s.Balances[tx.From] -= tx.Amount
	s.Balances[tx.To] += tx.Amount
	if s.Used[tx.From] == nil {
		s.Used[tx.From] = map[uint32]bool{}
	}
	s.Used[tx.From][tx.LeafIndex] = true
	return nil
}

// Chain is a single-node blockchain with a mempool.
type Chain struct {
	Difficulty uint8
	Blocks     []*Block

	state   *State
	genesis map[string]int64
	mempool []*Transaction
	pending map[string]map[uint32]bool
	spend   map[string]int64
}

// NewChain creates a chain, mines the genesis block and allocates the initial
// balances. The genesis block carries no transactions.
func NewChain(difficulty uint8, genesis map[string]int64) (*Chain, error) {
	if difficulty > MaxDifficulty {
		return nil, fmt.Errorf("%w: difficulty %d", ErrBadPoW, difficulty)
	}
	st := newState()
	for addr, amount := range genesis {
		if !ValidAddress(addr) || amount <= 0 {
			return nil, fmt.Errorf("%w: bad genesis allocation", ErrMalformedTx)
		}
		st.Balances[addr] = amount
	}
	g := &Block{Index: 0, Time: 0, PrevHash: GenesisPrevHash, MerkleRoot: hex.EncodeToString(TransactionRoot(nil))}
	g.Mine(difficulty)
	return &Chain{
		Difficulty: difficulty,
		Blocks:     []*Block{g},
		state:      st,
		genesis:    genesis,
		pending:    map[string]map[uint32]bool{},
		spend:      map[string]int64{},
	}, nil
}

// Balance returns the confirmed balance of addr.
func (c *Chain) Balance(addr string) int64 { return c.state.Balances[addr] }

// Available returns the balance minus what the mempool has already committed.
func (c *Chain) Available(addr string) int64 { return c.state.Balances[addr] - c.spend[addr] }

// Submit validates a transaction against the confirmed state and the mempool,
// then adds it to the mempool.
func (c *Chain) Submit(tx *Transaction) error {
	if err := checkTx(tx, c.state, c.pending, c.spend); err != nil {
		return err
	}
	c.mempool = append(c.mempool, tx)
	c.spend[tx.From] += tx.Amount
	if c.pending[tx.From] == nil {
		c.pending[tx.From] = map[uint32]bool{}
	}
	c.pending[tx.From][tx.LeafIndex] = true
	return nil
}

// checkTx performs every stateful validation rule: signature, leaf binding,
// one-time leaf reuse, and available balance.
func checkTx(tx *Transaction, st *State, pending map[string]map[uint32]bool, spend map[string]int64) error {
	if tx == nil {
		return fmt.Errorf("%w: nil transaction", ErrMalformedTx)
	}
	if !ValidAddress(tx.From) || !ValidAddress(tx.To) {
		return fmt.Errorf("%w: bad address", ErrMalformedTx)
	}
	if tx.Amount <= 0 {
		return fmt.Errorf("%w: amount must be positive", ErrMalformedTx)
	}
	root, err := hex.DecodeString(tx.From)
	if err != nil {
		return fmt.Errorf("%w: bad sender", ErrMalformedTx)
	}
	if !mss.Verify(root, tx.SigningBytes(), tx.Signature) {
		return fmt.Errorf("%w: from %s leaf %d", ErrInvalidSignature, short(tx.From), tx.LeafIndex)
	}
	if len(tx.Signature) < 4 || binary.BigEndian.Uint32(tx.Signature[:4]) != tx.LeafIndex {
		return fmt.Errorf("%w: field %d", ErrLeafMismatch, tx.LeafIndex)
	}
	if st.leafUsed(tx.From, tx.LeafIndex) || pending[tx.From][tx.LeafIndex] {
		return fmt.Errorf("%w: %s leaf %d", ErrLeafReused, short(tx.From), tx.LeafIndex)
	}
	if available := st.Balances[tx.From] - spend[tx.From]; available < tx.Amount {
		return fmt.Errorf("%w: %s has %d available, needs %d", ErrInsufficientBalance, short(tx.From), available, tx.Amount)
	}
	return nil
}

// Mine seals the mempool into a new block, applies it, and resets the mempool.
func (c *Chain) Mine() (*Block, error) {
	prev := c.Blocks[len(c.Blocks)-1]
	txs := append([]*Transaction(nil), c.mempool...)
	b := &Block{
		Index:        prev.Index + 1,
		Time:         prev.Time + BlockInterval,
		PrevHash:     prev.Hash,
		MerkleRoot:   hex.EncodeToString(TransactionRoot(txs)),
		Transactions: txs,
	}
	b.Mine(c.Difficulty)

	next := c.state.clone()
	for i, tx := range txs {
		if err := next.apply(tx); err != nil {
			return nil, fmt.Errorf("mine: tx %d: %w", i, err)
		}
	}
	c.state = next
	c.Blocks = append(c.Blocks, b)
	c.mempool = nil
	c.pending = map[string]map[uint32]bool{}
	c.spend = map[string]int64{}
	return b, nil
}

// Validate re-checks the whole chain from genesis.
func (c *Chain) Validate() error { return ValidateChain(c.Blocks, c.genesis) }

// ValidateChain re-verifies hashes, links, proof of work, transaction roots,
// signatures, leaf reuse and balances for every block.
func ValidateChain(blocks []*Block, genesis map[string]int64) error {
	if len(blocks) == 0 {
		return fmt.Errorf("%w: empty chain", ErrBadGenesis)
	}
	g := blocks[0]
	if g.Index != 0 || g.PrevHash != GenesisPrevHash || len(g.Transactions) != 0 {
		return fmt.Errorf("%w: bad genesis header", ErrBadGenesis)
	}
	if g.ComputeHash() != g.Hash {
		return fmt.Errorf("%w: genesis", ErrBadBlockHash)
	}
	if !hasLeadingZeroBits(g.Hash, g.Difficulty) {
		return fmt.Errorf("%w: genesis", ErrBadPoW)
	}
	if g.MerkleRoot != hex.EncodeToString(TransactionRoot(nil)) {
		return fmt.Errorf("%w: genesis", ErrBadMerkleRoot)
	}

	st := newState()
	for addr, amount := range genesis {
		if !ValidAddress(addr) || amount <= 0 {
			return fmt.Errorf("%w: bad genesis allocation", ErrMalformedTx)
		}
		st.Balances[addr] = amount
	}

	prev := g
	for i := 1; i < len(blocks); i++ {
		b := blocks[i]
		if b.Index != prev.Index+1 {
			return fmt.Errorf("%w: block %d", ErrBadPrevHash, b.Index)
		}
		if b.PrevHash != prev.Hash {
			return fmt.Errorf("%w: block %d", ErrBadPrevHash, b.Index)
		}
		if b.Difficulty != g.Difficulty {
			return fmt.Errorf("%w: block %d", ErrBadPoW, b.Index)
		}
		if b.ComputeHash() != b.Hash {
			return fmt.Errorf("%w: block %d", ErrBadBlockHash, b.Index)
		}
		if !hasLeadingZeroBits(b.Hash, b.Difficulty) {
			return fmt.Errorf("%w: block %d", ErrBadPoW, b.Index)
		}
		if b.MerkleRoot != hex.EncodeToString(TransactionRoot(b.Transactions)) {
			return fmt.Errorf("%w: block %d", ErrBadMerkleRoot, b.Index)
		}
		for j, tx := range b.Transactions {
			if err := checkTx(tx, st, nil, nil); err != nil {
				return fmt.Errorf("block %d tx %d: %w", b.Index, j, err)
			}
			if err := st.apply(tx); err != nil {
				return fmt.Errorf("block %d tx %d: %w", b.Index, j, err)
			}
		}
		prev = b
	}
	return nil
}

// Wallet wraps an MSS signer and its address (the hex Merkle root).
type Wallet struct {
	Signer  *mss.Signer
	Address string
}

// NewWallet creates a wallet with a random seed.
func NewWallet(height uint32) (*Wallet, error) {
	s, err := mss.NewSigner(height)
	if err != nil {
		return nil, err
	}
	return newWallet(s)
}

// WalletFromSeed creates a wallet deterministically, which keeps demos and tests
// reproducible.
func WalletFromSeed(seed [32]byte, height uint32) (*Wallet, error) {
	s, err := mss.NewSignerFromSeed(seed, height)
	if err != nil {
		return nil, err
	}
	return newWallet(s)
}

func newWallet(s *mss.Signer) (*Wallet, error) {
	w := &Wallet{Signer: s, Address: hex.EncodeToString(s.PublicKey())}
	if !ValidAddress(w.Address) {
		return nil, fmt.Errorf("chain: bad wallet address")
	}
	return w, nil
}

// Send signs a transfer with the next unused one-time leaf.
func (w *Wallet) Send(to string, amount int64) (*Transaction, error) {
	if !ValidAddress(to) || amount <= 0 {
		return nil, fmt.Errorf("%w: bad recipient or amount", ErrMalformedTx)
	}
	tx := &Transaction{From: w.Address, To: to, Amount: amount}
	sig, idx, err := w.Signer.SignWithIndex(tx.SigningBytes())
	if err != nil {
		return nil, err
	}
	tx.LeafIndex = idx
	tx.Signature = sig
	return tx, nil
}

// hashDomain returns SHA-256(label || data).
func hashDomain(label string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// short renders an address for error messages.
func short(addr string) string {
	if len(addr) <= 12 {
		return addr
	}
	return addr[:12] + "..."
}

func appendU32(buf []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(buf, b[:]...)
}

func appendU64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}
