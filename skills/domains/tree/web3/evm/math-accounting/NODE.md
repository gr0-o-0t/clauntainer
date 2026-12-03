---
name: web3/evm/math-accounting
when: share/asset conversions, fees, interest or reward indices, mulDiv/FixedPoint/WadRay math, unchecked blocks, casts (uint128/int256), multiple token decimals, or any internal balance bookkeeping
---

# Math and accounting

Goal: break an invariant from the evm NODE (sum of shares, solvency, fee
conservation) by rounding, overflow, decimals or bookkeeping drift. These
bugs are the most common high findings in audit contests, and static tools
miss them.

## Hunt

1. **Rounding direction**: every division in a conversion must round
   against the user (mint/deposit rounds shares down, withdraw/redeem rounds
   assets owed down and shares burned up). Find each `/`, `mulDiv`,
   `mulWadDown`/`Up` and check its direction. Then test the edge cases:
   result 0 (deposit dust → 0 shares, but assets kept; withdraw dust → 0
   shares burned, but assets paid out, repeated in a loop).
2. **First-depositor / share-inflation**: empty vault, attacker mints 1 wei
   of shares, donates assets directly, and the victim's deposit rounds to 0
   shares. Look for a missing virtual-shares/decimals offset (OZ 4.9+),
   dead shares or a minimum deposit. Applies to every "shares = assets ×
   supply / total" pool, not only ERC-4626 (cToken forks with an empty
   market: the Hundred/Sonne class).
3. **Precision loss order**: divide-before-multiply. Small-decimals tokens
   (USDC 6, WBTC 8) in 18-decimal math, where per-second reward rates round
   to 0. Rate × time for short intervals truncated, so calling often
   freezes accrual.
4. **Decimals**: amounts with different decimals compared or added.
   `decimals()` assumed 18. Oracle decimals ≠ token decimals.
5. **Overflow/casts**: `unchecked` blocks (verify each bound by hand). Silent
   downcasts `uint128(x)` / `int256(x)` / `uint256(int)` (no SafeCast).
   Solidity < 0.8 without SafeMath. Assembly arithmetic.
6. **Bookkeeping vs. real balances**: internal accounting (`totalAssets`
   stored) vs. `balanceOf(this)`. Donations break the second; fee-on-
   transfer, rebasing or blacklistable tokens break the first. Look for
   values updated on one path and not on another (fee accrued in deposit but
   not in withdraw; `totalBorrows` updated before interest accrues).
   Stale index on transfer (rewards checkpoint not updated before balance
   changes, so users claim on balance they didn't hold).
7. **Fees**: fee taken twice or never on some path; fee rounding to zero for
   small amounts, which lets users split trades to skip it; fee recipient
   receiving shares that dilute users incorrectly.

## Tool assists

The project's invariants as a Foundry invariant test or Echidna properties
(`echidna . --contract <Harness> --test-mode assertion`), with a handler
that calls deposit/withdraw/transfer with small and huge amounts. Halmos on
pure math helpers (`halmos --function check_`). Differential test against a
high-precision Python model for formulas (`uv pip install` mpmath).

## False positives

Rounding that loses ≤ 1 wei per op in favor of the protocol. Dust loss with
no repeatable profit. Note it as informational only.
