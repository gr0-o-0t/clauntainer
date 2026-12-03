---
name: web3/evm/signatures
when: ecrecover, ECDSA.recover, SignatureChecker, EIP-712 (_hashTypedDataV4, DOMAIN_SEPARATOR), permit/permit2, meta-transactions, off-chain orders, MerkleProof, isValidSignature (ERC-1271)
---

# Signatures, permits, merkle proofs

Goal: get a state change authorized by a signature/proof the signer never
gave for that action, or replay one they gave.

## Hunt

1. **Replay**: no nonce, or a nonce not incremented/consumed on every path.
   No `deadline`. No `chainId` in the domain (replays across chains and
   forks; also a DOMAIN_SEPARATOR cached at deploy and not recomputed when
   `block.chainid` changes). No `address(this)` in the domain (replays
   across the protocol's other deployments/contracts). Same struct signed for
   two different functions without a distinct typehash.
2. **What is signed vs. what is used**: every parameter that affects the
   outcome (amount, recipient, token, fee, expiry, calldata) must be in the
   hash. Missing ones are attacker-chosen. Check `abi.encodePacked` with two
   dynamic types (`bytes`, `string`, arrays): hash collisions by shifting
   bytes between fields.
3. **ecrecover pitfalls**: returns `address(0)` on bad signatures, so compare
   against an uninitialized signer variable (`signer == address(0)`) and
   pass. Malleable `s` (upper half) giving a second valid signature, which
   matters when the signature bytes themselves are used as the replay key.
   Use OZ ECDSA ≥ 4.7.3 (CVE-2022-35961 for compact signatures).
4. **ERC-1271 contract signers**: `isValidSignature` of a smart wallet that
   returns the magic value for anything. Signer check skipped when
   `signer.code.length > 0`. Counterfactual (not yet deployed) wallets.
5. **Permit**: tokens without `permit` whose `fallback` doesn't revert (WETH
   style), so `permit` "succeeds" silently and a later `transferFrom` uses a
   pre-existing allowance (the Multichain anySwap class). Permit front-run
   griefing (someone submits the permit first, the victim's tx reverts) when
   the flow doesn't try/catch it. Permit2: the signed `spender`/`witness` not
   checked.
6. **Merkle proofs**: leaf = `keccak256(abi.encodePacked(a, b))` of 64 bytes
   is the same length as an inner node (second-preimage: an inner node
   passes as a leaf; double-hash leaves fix it). Claimed flag keyed on
   something other than the leaf/index. Root updatable by a weaker role.
7. **Off-chain orders (DEX/NFT marketplaces)**: cancellation not checked
   on every fill path; partial fills overflowing the signed amount; order
   matching that lets a third party pick the counter-order.

## Tool assists

Static tools barely cover this class. List the hash builders
(`rg -n 'keccak256|_hashTypedDataV4|ecrecover|recover\('`) and diff each
signed struct against the arguments of the function that uses it. Generate
signatures in tests with `vm.sign(pk, digest)`.

## False positives

Replays that lead to the same outcome (an idempotent action). Signatures
used only off-chain.
