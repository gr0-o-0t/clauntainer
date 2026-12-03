---
name: web3/evm/oracle
when: contract reads a price or rate — AggregatorV3Interface/latestRoundData, getReserves, slot0, observe/consult (TWAP), balanceOf-based pricing, getRate/getVirtualPrice/convertToAssets of another protocol, Pyth/RedStone/Chronicle/API3 feeds
---

# Oracles and price manipulation

Goal: make the protocol act on a price the attacker chose (borrow too much,
liquidate the healthy, mint cheap, redeem dear).

## Hunt: list every price source, then for each

1. **Spot prices from a pool**: `getReserves`, `slot0`,
   `balanceOf(pool)` ratios, or the LP-token price as reserves × prices. All
   are movable within one tx with a flash loan. Cost to move = pool depth.
   Compute the profit: move the price, act, move it back. For LP tokens,
   fair-reserves pricing (the Alpha Homora formula) is the fix to look for.
2. **TWAP**: window length vs. the cost of holding the price across blocks.
   Short windows (< 30 min) on thin pools are manipulable, especially on
   L2s/PoS where one validator may propose consecutive blocks. Check whether
   `observe` handles a pool whose cardinality is too low (reverts, or falls
   back to spot).
3. **Chainlink**: `latestRoundData` without checking `updatedAt` staleness
   against the feed's heartbeat (per feed, not a global constant),
   `answer <= 0`, or `answeredInRound`. Decimals assumed 8 (some feeds have
   18). Using a USD feed for a token pegged to something else. The wrong
   feed address per chain. Min/max answer circuit-breaker clamping during
   a crash (the LUNA class). L2: no sequencer-uptime feed check and
   grace period.
4. **Exchange-rate oracles**: vault `convertToAssets`, `pricePerShare`,
   `getRate`, `exchangeRateStored`. Can the attacker inflate them by
   donating (direct transfer) to the vault/cToken? Read-only reentrancy
   inconsistency (see `reentrancy`).
5. **Push oracles (Pyth etc.)**: the user supplies the price update in the
   same tx, so check confidence intervals, staleness and `publishTime`, and
   whether the attacker can choose between two valid prices (an old one and
   a new one) inside the validity window.
6. **Fallback and composition**: fallback to a weaker source when the
   primary reverts (can the attacker make the primary revert?). Price A/B
   computed as A/USD ÷ B/USD with mismatched decimals or staleness. Min/max
   of two sources that an attacker can push one way.
7. **Hard-coded or admin prices**: stablecoins pinned at $1 (depeg = free
   arbitrage against the protocol).

## PoC shape

A fork test. Flash-borrow (Balancer v2 vault: zero fee), manipulate the
source, run the protocol action, unwind, repay, assert profit. Print the
manipulated price next to the real one.

## False positives

A spot price used only for a view/UI, or guarded by a deviation check
against a robust oracle. A manipulation that costs more than the gain
(write down both numbers).
