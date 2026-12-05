package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

const testHeight = 3 // 8 leaves per wallet

func seedOf(name string) [32]byte {
	return sha256.Sum256([]byte("pq-simple wallet: " + name))
}

func wallet(t *testing.T, name string) *Wallet {
	t.Helper()
	w, err := WalletFromSeed(seedOf(name), testHeight)
	if err != nil {
		t.Fatalf("wallet %s: %v", name, err)
	}
	return w
}

func newChain(t *testing.T, difficulty uint8) (*Chain, *Wallet, *Wallet) {
	t.Helper()
	alice := wallet(t, "alice")
	bob := wallet(t, "bob")
	c, err := NewChain(difficulty, map[string]int64{alice.Address: 1000, bob.Address: 100})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	return c, alice, bob
}

func TestValidTransfer(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	if err := c.Validate(); err != nil {
		t.Fatalf("fresh chain invalid: %v", err)
	}
	tx, err := alice.Send(bob.Address, 250)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if err := c.Submit(tx); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	block, err := c.Mine()
	if err != nil {
		t.Fatalf("Mine: %v", err)
	}
	if len(block.Transactions) != 1 {
		t.Fatalf("block has %d transactions", len(block.Transactions))
	}
	if c.Balance(alice.Address) != 750 || c.Balance(bob.Address) != 350 {
		t.Fatalf("balances = %d/%d, want 750/350", c.Balance(alice.Address), c.Balance(bob.Address))
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !hasLeadingZeroBits(block.Hash, 8) {
		t.Fatal("block does not meet the difficulty target")
	}
}

func TestTamperedAmountRejected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	tx, _ := alice.Send(bob.Address, 10)
	tx.Amount = 100_000
	if err := c.Submit(tx); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}

func TestLeafReuseRejected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	first, _ := alice.Send(bob.Address, 10)
	if err := c.Submit(first); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := c.Mine(); err != nil {
		t.Fatalf("Mine: %v", err)
	}

	// An old backup starts at leaf 0 again and signs a different transaction.
	backup := wallet(t, "alice")
	second, _ := backup.Send(bob.Address, 999)
	if second.LeafIndex != 0 {
		t.Fatalf("backup used leaf %d, want 0", second.LeafIndex)
	}
	if err := c.Submit(second); !errors.Is(err, ErrLeafReused) {
		t.Fatalf("error = %v, want ErrLeafReused", err)
	}
}

func TestOverspendRejected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	tx, _ := alice.Send(bob.Address, 1001)
	if err := c.Submit(tx); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("error = %v, want ErrInsufficientBalance", err)
	}
}

func TestWrongSenderRejected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	tx, _ := bob.Send(alice.Address, 10)
	tx.From = alice.Address // claim to be Alice with Bob's key
	if err := c.Submit(tx); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}

func TestHistoryTamperDetected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	tx, _ := alice.Send(bob.Address, 10)
	if err := c.Submit(tx); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := c.Mine(); err != nil {
		t.Fatalf("Mine: %v", err)
	}

	c.Blocks[1].Transactions[0].Amount = 999_999
	if err := c.Validate(); err == nil {
		t.Fatal("tampered chain validated")
	}

	// A stronger attacker fixes the Merkle root and re-mines; the signature is
	// what still catches the edit.
	c.Blocks[1].MerkleRoot = hex.EncodeToString(TransactionRoot(c.Blocks[1].Transactions))
	c.Blocks[1].Mine(8)
	if err := c.Validate(); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}

func TestBadPrevHashDetected(t *testing.T) {
	c, alice, bob := newChain(t, 8)
	tx, _ := alice.Send(bob.Address, 10)
	if err := c.Submit(tx); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	b, err := c.Mine()
	if err != nil {
		t.Fatalf("Mine: %v", err)
	}
	b.PrevHash = GenesisPrevHash
	b.Mine(8)
	if err := c.Validate(); !errors.Is(err, ErrBadPrevHash) {
		t.Fatalf("error = %v, want ErrBadPrevHash", err)
	}
}

func TestEncodingIsInjective(t *testing.T) {
	a := &Transaction{From: "aa", To: "bb", Amount: 1}
	b := &Transaction{From: "aab", To: "b", Amount: 1}
	if string(a.SigningBytes()) == string(b.SigningBytes()) {
		t.Fatal("different field splits produced the same payload")
	}
}
