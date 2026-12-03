---
name: web3/evm/defi/vaults
when: ERC4626 or custom share vaults, deposit/mint/withdraw/redeem, strategies, harvest/compound, pricePerShare, withdrawal queues, LST/LRT wrappers
---

# Vaults and yield

Invariant: shares × pricePerShare ≤ assets held + assets in strategies.
No user can withdraw more than they put in plus their share of the yield.
Losses are socialized as documented.

## Hunt

1. **Share inflation and rounding**: see `math-accounting` (first
   depositor, donation, rounding direction in all four ERC-4626 entry
   points, and `preview*` functions matching what the real call does,
   which integrators rely on, per EIP-4626 rounding rules).
2. **totalAssets**: includes assets an attacker can move (spot-valued LP,
   idle balance donated, strategy reporting a manipulable value). Excludes
   pending losses or fees, letting users exit before a loss is realized
   (front-run a loss report or a slashing event).
3. **Harvest/compound**: callable by anyone and swaps rewards with no
   slippage (sandwich, see `mev-ordering`). Yield credited instantly on
   harvest, so deposit-before/withdraw-after captures it (look for a missing
   profit-unlock period like Yearn's `profitMaxUnlockTime`).
4. **Strategies**: strategy returns less than reported on withdraw, and the
   loss falls on the last withdrawer. Emergency exit path that skips
   accounting. Strategy migration losing track of funds.
5. **Withdrawal queues / async redeem (ERC-7540, LST unstaking)**:
   request-then-claim where the exchange rate is fixed at request time while
   losses happen in between (users exit losses), or fixed at claim time
   while gains accrue to requesters who no longer bear risk. Cancel paths
   double-counting. Queue DoS with many tiny requests.
6. **Wrappers of LST/LRTs**: rate source (see `oracle`), rebasing vs.
   non-rebasing variants mixed, slashing not reflected.
7. **Fees**: performance fee minted as shares on unrealized/manipulable
   gains. Management fee accrual based on stale timestamps.

## Invariant harness

Multiple users deposit/withdraw/transfer shares, with harvest and loss
events in between. Assert no user's redeem value grows from another user's
action alone, and that `convertToAssets(totalSupply) ≤ totalAssets`.
