// Command demo runs a short, deterministic tour: two wallets, one valid
// transfer, and three attacks that the chain rejects.
//
//	go run ./cmd/demo
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"pq-blockchain-simple/chain"
	"pq-blockchain-simple/mss"
)

const (
	height     = 4 // 16 one-time signatures per wallet
	difficulty = 16
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(1)
	}
}

func run() error {
	line := "----------------------------------------------------------------------"
	section := func(n int, title string) {
		fmt.Println(line)
		fmt.Printf("[%d] %s\n", n, title)
		fmt.Println(line)
	}

	fmt.Println("======================================================================")
	fmt.Println(" QUANTUM-RESISTANT BLOCKCHAIN DEMO (MSS over W-OTS, SHA-256, stdlib only)")
	fmt.Println("======================================================================")
	fmt.Println()

	// [1] Wallets ---------------------------------------------------------
	section(1, "WALLETS (MSS height 4 = 16 one-time signatures each)")
	alice, err := chain.WalletFromSeed(seed("alice"), height)
	if err != nil {
		return err
	}
	bob, err := chain.WalletFromSeed(seed("bob"), height)
	if err != nil {
		return err
	}
	fmt.Printf(" Alice  %s\n", alice.Address)
	fmt.Printf(" Bob    %s\n", bob.Address)
	fmt.Println(" An address is the 32-byte Merkle root: public key and address are one.")
	fmt.Println()

	// [2] Valid transfer --------------------------------------------------
	section(2, "VALID TRANSFER")
	c, err := chain.NewChain(difficulty, map[string]int64{alice.Address: 1000, bob.Address: 500})
	if err != nil {
		return err
	}
	tx, err := alice.Send(bob.Address, 250)
	if err != nil {
		return err
	}
	fmt.Printf(" Signed:  Alice -> Bob %d coins, leaf %d, tx %d bytes\n", tx.Amount, tx.LeafIndex, tx.Size())
	fmt.Printf("          signature %d bytes = 4 index + %d W-OTS + %d path\n",
		len(tx.Signature), mss.WOTSSize, height*32)
	if err := c.Submit(tx); err != nil {
		return err
	}
	block, err := c.Mine()
	if err != nil {
		return err
	}
	fmt.Printf(" Mined:   block %d, nonce %d, hash %s...\n", block.Index, block.Nonce, block.Hash[:24])
	fmt.Printf(" Balances: Alice %d, Bob %d\n", c.Balance(alice.Address), c.Balance(bob.Address))
	if err := c.Validate(); err != nil {
		return err
	}
	fmt.Println(" ValidateChain: OK (hash, PoW, Merkle root, signature, leaf, balance)")
	fmt.Println()

	// [3] Attack 1: tamper with the amount --------------------------------
	section(3, "ATTACK 1: EDIT A SIGNED AMOUNT")
	tampered, err := alice.Send(bob.Address, 10)
	if err != nil {
		return err
	}
	fmt.Printf(" Signed:  Alice -> Bob %d coins, leaf %d\n", tampered.Amount, tampered.LeafIndex)
	tampered.Amount = 100_000
	fmt.Printf(" Attacker changes the amount to %d.\n", tampered.Amount)
	err = c.Submit(tampered)
	fmt.Printf(" Submit:  REJECTED: %v\n", err)
	if !errors.Is(err, chain.ErrInvalidSignature) {
		return fmt.Errorf("expected ErrInvalidSignature, got %v", err)
	}
	fmt.Println(" Reason:  the amount is inside the signed payload, so the W-OTS digest")
	fmt.Println("          changes and the revealed chain values no longer match.")
	fmt.Println()

	// [4] Attack 2: reuse a one-time leaf ----------------------------------
	section(4, "ATTACK 2: REUSE A ONE-TIME LEAF")
	backup, err := chain.WalletFromSeed(seed("alice"), height)
	if err != nil {
		return err
	}
	reused, err := backup.Send(bob.Address, 900)
	if err != nil {
		return err
	}
	fmt.Printf(" Restored an old backup of Alice: it starts again at leaf %d.\n", reused.LeafIndex)
	fmt.Printf(" Backup signs Alice -> Bob %d coins, leaf %d.\n", reused.Amount, reused.LeafIndex)
	err = c.Submit(reused)
	fmt.Printf(" Submit:  REJECTED: %v\n", err)
	if !errors.Is(err, chain.ErrLeafReused) {
		return fmt.Errorf("expected ErrLeafReused, got %v", err)
	}
	fmt.Println(" Reason:  a W-OTS signature reveals part of each hash chain. Two")
	fmt.Println("          signatures from one leaf leak values for two different digests,")
	fmt.Println("          which is enough to forge. Each leaf must be used exactly once.")
	fmt.Println()

	// [5] Attack 3: rewrite history ---------------------------------------
	section(5, "ATTACK 3: REWRITE HISTORY")
	originalAmount := block.Transactions[0].Amount
	block.Transactions[0].Amount = 1_000_000
	fmt.Printf(" Edited block 1: amount %d -> %d.\n", originalAmount, block.Transactions[0].Amount)
	err = c.Validate()
	fmt.Printf(" ValidateChain: REJECTED: %v\n", err)
	if !errors.Is(err, chain.ErrBadMerkleRoot) {
		return fmt.Errorf("expected ErrBadMerkleRoot, got %v", err)
	}
	block.MerkleRoot = hex.EncodeToString(chain.TransactionRoot(block.Transactions))
	block.Mine(difficulty)
	fmt.Printf(" Attacker fixes the Merkle root and re-mines: nonce %d.\n", block.Nonce)
	err = c.Validate()
	fmt.Printf(" ValidateChain: REJECTED: %v\n", err)
	if !errors.Is(err, chain.ErrInvalidSignature) {
		return fmt.Errorf("expected ErrInvalidSignature, got %v", err)
	}
	fmt.Println(" Reason:  re-mining is cheap, but the attacker cannot produce a W-OTS")
	fmt.Println("          signature for the edited transaction without Alice's leaf secret.")
	block.Transactions[0].Amount = originalAmount
	block.MerkleRoot = hex.EncodeToString(chain.TransactionRoot(block.Transactions))
	block.Mine(difficulty)
	if err := c.Validate(); err != nil {
		return err
	}
	fmt.Println(" Restored the honest block: ValidateChain OK again.")
	fmt.Println()

	// [6] Sizes ------------------------------------------------------------
	section(6, "SIZES")
	fmt.Printf(" address (Merkle root)          %4d bytes\n", mss.N)
	fmt.Printf(" MSS signature (h=%d)            %4d bytes\n", height, len(tx.Signature))
	fmt.Printf(" W-OTS signature                %4d bytes\n", mss.WOTSSize)
	fmt.Printf(" transaction with signature     %4d bytes\n", tx.Size())
	fmt.Printf(" block with 1 transaction       %4d bytes\n", len(block.Bytes()))
	fmt.Println(" An ECDSA signature is 64 bytes, so this is about 36x larger.")
	fmt.Println(" That is the price of hash-based (quantum-resistant) signatures.")
	fmt.Println()
	fmt.Println(" DEMO COMPLETE: 1 transfer mined, 3 attacks rejected, chain valid")
	return nil
}

// seed returns a fixed 32-byte seed so every run produces the same output.
func seed(name string) [32]byte {
	return sha256.Sum256([]byte("pq-simple demo: " + name))
}
