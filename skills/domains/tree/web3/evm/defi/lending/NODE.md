---
name: web3/evm/defi/lending
when: borrow/repay/liquidate functions, collateral factors, health factor or account liquidity, interest rate models, cToken/aToken/debt tokens, isolated or permissionless markets
---

# Lending markets

Invariant: every position is overcollateralized at the oracle price, or
liquidatable. Total debt ≤ total collateral value. Interest accrues to
lenders exactly as borrowers pay.

## Hunt

1. **Health check coverage**: every action that lowers a user's collateral
   or raises debt (borrow, withdraw, transfer of collateral tokens, disable
   collateral, change e-mode or market, flash-loan paths) must recheck
   health after the state change. Find the one path that skips it. Common
   gaps are collateral-token `transfer` hooks and batch/multicall routers.
2. **Liquidation**: incentive > 100% of seized value, letting
   self-liquidation profit. Close factor/rounding letting the liquidator
   leave dust positions that are unprofitable to liquidate (bad debt). Seize
   from the wrong market. Liquidation blocked when paused/when the
   oracle reverts/when a collateral token blacklists (positions stuck while
   prices fall). No bad-debt socialization, so the last withdrawers lose.
3. **Oracle**: collateral priced from a manipulable source (see `oracle`).
   The collateral token is the protocol's own LP/vault share (circular
   pricing, donation-inflatable exchange rate).
4. **Empty markets**: a new market with 0 supply and an exchange rate
   inflatable by donation (the Compound-fork empty-market class: Hundred,
   Sonne, Onyx). Check how markets are listed and whether a seed deposit
   and burned shares are enforced in the same tx.
5. **Interest accrual**: `accrueInterest` not called before reading
   balances/rates in some path (stale index). Utilization > 100% via
   donations or rounding. Rate model with `kink` math that overflows or
   reverts at extreme utilization (blocks repay and liquidation).
6. **Debt tokens and accounting**: repay on behalf with rounding that
   leaves debt at 0 but owes 1 wei of shares, or the reverse. Borrow of
   amounts that round to 0 shares of debt (free borrows, repeated).
   Transferable debt/credit delegation without a check.
7. **Isolation/e-mode/caps**: supply/borrow caps checked before fees or
   interest. Isolated-mode debt ceiling bypassed through a second account
   path.
8. **Flash loans in the protocol itself**: fees, reentrancy into deposit/
   borrow during the callback, `flashLoan` as a free way to move the
   exchange rate.

## Invariant harness

Handler with supply/borrow/repay/withdraw/liquidate/price-move actions over
2–3 users. Invariants: no healthy account becomes insolvent without a
price move; sum of debts ≤ sum of borrowed; the protocol can always pay
back suppliers once debt is repaid.
