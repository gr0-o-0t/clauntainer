---
name: web3/offchain
when: code that holds keys or builds transactions off-chain — keepers/liquidation bots, relayers, oracle updaters, indexers/subgraphs feeding a UI, wallet backends, dApp frontends using ethers/viem/wagmi/@solana/web3.js, private keys or mnemonics in config
---

# Off-chain web3 components

The generic audit lanes (semgrep, deps, secrets) cover the code. This leaf
adds what is specific to components that sign or decide on-chain actions.

## Hunt

1. **Key handling**: private keys/mnemonics in repo history
   (`scripts/scan-secrets.sh` also matches hex keys, so check `git log -p`
   hits), in env files baked into images, logged on error, or sent to an
   RPC/telemetry endpoint. A hot key with more power than the job needs
   (keeper key = contract owner). Any leaked key: check on-chain what it
   still controls (`cast nonce`, `cast balance`, role lookups). That is the
   impact.
2. **Transaction building**: amounts, recipients or calldata taken from an
   untrusted source (an API, indexer, user input, price feed) and signed
   without bounds, so the attacker steers the signer (the relayer signs
   whatever the queue says). Slippage/minOut computed from a manipulable
   on-chain spot read right before sending.
3. **Trusting RPC/indexer data**: a single RPC provider's answers taken as
   truth (a malicious or lagging RPC). Finality: acting on blocks that can
   reorg (deposits credited at 1 confirmation). Event parsing that accepts
   events from any contract address with the right signature (spoofed
   `Transfer`/`Deposit` events from an attacker contract).
4. **Oracle/keeper liveness**: the bot can be made to crash or stall
   (unhandled revert, a poisoned queue item, gas spikes), and the contract
   has no fallback, so positions go unliquidated and prices go stale (see
   `evm/oracle` staleness). Nonce management bugs that stall all later txs.
5. **Frontend / wallet interaction**: signing requests whose displayed data
   differs from what is signed (`eth_sign` / raw hashes / opaque permit2
   witnesses). Approvals requested for `type(uint256).max` to an
   upgradeable contract. Contract addresses taken from URL params or an API
   at runtime. Dependency/supply-chain risk in the wallet-connector packages
   (the Ledger Connect Kit 2023 class). These are leads for the generic
   deps lane, tagged with this leaf.
6. **Signature services**: backends that sign permits/vouchers/allowlist
   entries for users. Rate limits, replay (see `evm/signatures`), and
   whether user input reaches the signed struct unvalidated.

## Impact

State it on-chain: which funds or roles become reachable once the off-chain
weakness is used, with the contract call that moves them.
