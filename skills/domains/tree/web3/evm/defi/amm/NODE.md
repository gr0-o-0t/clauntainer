---
name: web3/evm/defi/amm
when: swap/addLiquidity/removeLiquidity, reserves or invariant curves (x*y=k, stableswap, concentrated liquidity ticks/sqrtPriceX96), bonding curves, LP tokens, routers
---

# AMMs and DEXes

Invariant: the pool's curve invariant never decreases across a swap (net
of fees). LP shares redeem for their pro-rata reserves. Fees go to whom the
docs say.

## Hunt

1. **Invariant check**: the swap verifies `k` (or the stableswap D) after
   transfers using *actual balances*, with fees applied in the right
   units. Look for an off-by-decimals fee adjustment (the Uranium Finance
   1000 vs. 10000 class) and an invariant computed before the callback in
   flash swaps.
2. **Reserves vs. balances**: `sync`/`skim` behavior, donations changing the
   price for the next swap, and fee-on-transfer or rebasing tokens desyncing
   reserves (see `external-calls-tokens`).
3. **Stableswap math**: Newton iterations that don't converge or return
   early (`get_D`/`get_y` at extreme imbalance), amplification-coefficient
   ramp manipulation, rate providers (for LSTs) read from manipulable
   sources, precision multipliers for non-18 tokens.
4. **Concentrated liquidity**: tick crossing and fee-growth accounting
   (`feeGrowthInside` underflow is expected and wraps, so don't flag that, but a
   fork that "fixes" it with checked math reverts swaps). Liquidity
   positions minted at ticks outside the valid range. JIT liquidity
   (a fee-capture policy question, low).
5. **Bonding curves / launchpads**: buy/sell asymmetry (rounding or fee)
   that a round trip profits from. Graduation/migration to a DEX that can be
   front-run: pre-create the pair at a bad price, then migration adds
   liquidity at the attacker's ratio.
6. **First LP and LP pricing**: minimum liquidity burned? LP token valued
   as `reserve0*p0 + reserve1*p1` by other protocols (see `oracle`).
7. **Routers and hooks**: routers that hold user approvals and accept
   arbitrary pool/path addresses (fake pool drains the approval). Uniswap v4
   hooks: hook permissions vs. the address bits, `beforeSwap` delta
   returns, hooks that can be called by anyone, not only the PoolManager.
8. **Slippage and deadlines**: see `mev-ordering`.

## Invariant harness

Random swaps/adds/removes, then assert `k` never decreases, LP redeem ≤
deposited + fees, and a swap round trip never profits.
