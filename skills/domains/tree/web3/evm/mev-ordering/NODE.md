---
name: web3/evm/mev-ordering
when: swaps or trades (amountOutMin, slippage, deadline), liquidations, auctions, first-come claims, commit/reveal, keeper-triggered actions, or any function whose outcome depends on tx order or block.timestamp
---

# MEV, front-running, ordering

Goal: a searcher, block producer or L2 sequencer profits from, or
griefs, a user tx by reordering, inserting or delaying it.

## Hunt

1. **Slippage**: swaps with `amountOutMin = 0`, slippage computed on-chain
   from the same manipulable pool (`getAmountsOut` right before the swap
   protects nothing), slippage applied to the wrong leg, or protocol-
   internal swaps (harvest/compound/rebalance) with no minimum, which can
   be sandwiched by anyone who triggers or watches them.
2. **Deadlines**: `deadline = block.timestamp` is no deadline at all. A
   missing deadline lets a pending tx execute much later at a worse price.
3. **Front-runnable state**: initializers and `create`-address deploys (see
   `access-control`). First depositor (see `math-accounting`). Claims of a
   shared prize (bounties, the first valid solution, mint-allowlist with
   transferable proofs). `approve` race. Order cancellation front-run by a
   fill. Commit-reveal where the commit doesn't bind `msg.sender`.
4. **Back-running and timing**: reward accrual where depositing right
   before `notifyRewardAmount`/harvest and leaving right after captures
   the yield (stake-sniping; look for a missing time-weighting or
   lock). Liquidations where the liquidator can choose the
   amount/ordering to leave bad debt. Oracle-update front-running: trade
   on the old price when the new one is visible in the mempool (push
   oracles).
5. **Randomness**: `blockhash`, `block.timestamp`, `block.prevrandao` as
   randomness (validator-influenced, and readable by a contract in the same
   tx). Chainlink VRF requests that can be re-requested until the result is
   good.
6. **Timestamps**: `block.timestamp` comparisons at boundaries (`>` vs `>=`,
   giving a one-block window for double actions). Epoch transitions
   callable by anyone at the worst moment.

## Impact rules

Write down who extracts what, per tx. "User may receive less with no
minimum set" is low if the UI sets the minimum and the contract accepts it as
a parameter. It is high when the contract hard-codes 0 or computes it on-chain
from spot.

## PoC shape

A fork test with three actors in one test. The attacker tx runs, then the
victim tx (the parameters the frontend would send), then the attacker
unwind. Assert the victim gets less and the attacker more than in the run
without the attacker.

## False positives

Private-mempool-only flows are still front-runnable by the builder (note
the trust assumption, don't dismiss). L2s with a FCFS sequencer reduce, but
don't remove, ordering risk.
