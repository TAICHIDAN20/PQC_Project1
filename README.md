# pq-blockchain-simple

A small quantum-resistant blockchain in Go. Transactions are signed with a
**Merkle signature scheme (MSS)** built on **Winternitz one-time signatures
(W-OTS)**

## Run

```sh
go test ./...        # 15 tests, two packages
go run ./cmd/demo    # whole demo, deterministic, ~1 second
```

Go 1.22 or newer.

## Structure

```
mss/       W-OTS (67 hash chains) + Merkle tree + stateful signer
chain/     transactions, blocks, proof of work, state, validation, wallet
cmd/demo   scripted demo: 1 transfer, 3 rejected attacks, size summary
```

## How it works

- **W-OTS.** A digest is written in base 16: 64 digits plus 3 checksum digits.
  Each digit says how many times to hash one of 67 secret chain starts. The public
  key is every chain hashed 15 times; verification hashes the revealed values the
  remaining number of steps. Revealing part of a chain is why a key signs only once.
- **MSS.** Leaves are W-OTS public keys; the root is the public key (32 bytes) and
  also the address. A signature is `index (4) || W-OTS signature (2144) || h x 32`
  authentication path. Verification recovers the W-OTS key, hashes it into a leaf,
  climbs the path with the index bits and compares with the root.
- **Chain.** A transaction signs `"PQTX1" || From || To || Amount`; blocks commit
  to a transaction Merkle root and a proof of work (16 leading zero bits in the
  demo). State keeps balances and, per address, the set of spent leaves.

## The one-time rule

Every signature consumes one leaf. `Submit` and `ValidateChain` reject a second
transaction from the same leaf with `ErrLeafReused`. The demo shows why: an old
backup of a wallet starts at leaf 0 again, signs a different transaction, and is
rejected. Without that rule, two W-OTS signatures from one leaf would leak enough
chain values to forge signatures for that leaf.

## Limitations

This is only a project level prototype, not production cryptography. The signer is stateful and
keeps its leaf counter **in memory**: restarting a wallet from the same seed starts
at leaf 0 again, so a real system must persist `next_index` before signing. Keys
are finite (`2^h` signatures), signatures are large (2,276 bytes at h=4), proof of
work is trivial and there is no networking, no fees and no consensus. W-OTS here is
the classic construction with a checksum, real case can implement W-OTS+ or SLH-DSA.

