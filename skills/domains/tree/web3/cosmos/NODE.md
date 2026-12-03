---
name: web3/cosmos
when: CosmWasm contracts (cosmwasm_std, #[entry_point], ExecuteMsg) or Cosmos SDK chains/modules (go.mod with cosmos-sdk, x/<module>/keeper, ABCI BeginBlock/EndBlock, IBC)
---

# Cosmos SDK and CosmWasm

## Setup

CosmWasm: `need cargo && cargo test` and `cargo wasm` (cw-multi-test for
PoCs). SDK chains: `go test ./...` and the chain's own `simapp`/e2e harness
(interchaintest for IBC). The audit skill's Go lanes (semgrep, govulncheck)
still apply. For SDK chains, add `need gosec` and the audit skill's CodeQL lane
(Go) with Trail of Bits' Cosmos queries (`git clone
https://github.com/crytic/cosmos-sdk-codeql`): they flag map iteration,
panics and other non-determinism.

## CosmWasm hunt

1. **Sender checks**: `info.sender` compared with the stored admin/owner in
   every privileged `ExecuteMsg` arm. Messages that accept an `address`
   parameter and act on it.
2. **Address validation**: `Addr::unchecked` or raw `String` addresses
   stored without `deps.api.addr_validate` (case variations bypass equality
   checks and allowlists).
3. **Funds**: `info.funds` not checked (wrong denom accepted, extra denoms
   kept, multiple coins where one is expected). Native vs. CW20 confusion.
4. **Submessages and replies**: state saved before a submessage that later
   fails with `ReplyOn::Error` handled as success. Reentrancy-like ordering
   through `reply`.
5. **Arithmetic**: `Uint128` panics on overflow (DoS), but `Decimal`
   rounding and `checked_*` misuse don't. Division by zero in rates.
6. **Unbounded iteration** over `Map::range` in execute paths (gas DoS of
   withdraw/claim). Migrations (`migrate` entry) changing state shape.

## SDK chain hunt

1. **Determinism**: map iteration in Go (random order), floats, time.Now,
   goroutines or `rand` in state machine code cause a chain halt (consensus
   failure). Grep keeper and ABCI code for them.
2. **Panics in BeginBlock/EndBlock**: any panic there halts the chain.
   Unbounded loops there (attacker-grown stores) slow every block.
3. **Message validation**: `ValidateBasic`/handler checks of signers
   (`GetSigners` vs. the address actually acted on), amounts (negative,
   zero), denoms.
4. **Bank/module accounts**: module accounts that can receive funds when
   they shouldn't (`BlockedAddrs`). Minting/burning permissions wider than
   needed.
5. **IBC**: packet/acknowledgement handling that credits on send and fails
   to refund on timeout (or refunds twice). Denom trace spoofing. Middleware
   (ICS-20 hooks, packet-forward) executing contract calls with a
   spoofable sender. See `cross-chain` for the bridge logic.
6. **Fees and gas**: messages with no gas charged for unbounded work
   (spam DoS). Ante handler bypass via authz or nested `MsgExec`.
