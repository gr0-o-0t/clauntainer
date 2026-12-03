---
name: web3/evm/defi
when: the protocol holds pooled user funds — lending/borrowing, AMM/DEX, vaults/yield, staking/reward distribution, or on-chain governance
---

# DeFi — pick by protocol type

Classify the protocol from its README and core contracts, then take each
child that matches. Most protocols are two or three of them (a lending
market with a governance token, a vault that farms an AMM).

| signs in code | child |
|---|---|
| borrow, repay, liquidate, collateralFactor, healthFactor, LTV, cToken/aToken | `lending` |
| swap, addLiquidity, reserves, tick, sqrtPriceX96, k = x*y, bonding curve | `amm` |
| ERC4626, deposit/withdraw/shares, strategy, harvest, pricePerShare | `vaults` |
| stake, rewardPerToken, notifyRewardAmount, gauge, epoch, vesting, emissions | `staking-rewards` |
| propose, castVote, quorum, timelock, delegate, getPastVotes | `governance` |

Before the leaves, check whether the protocol is a fork (`git log --follow`
on the core file, or a header comment, or identical function names to
Compound/Aave/Uniswap/Synthetix/Yearn/Curve). If so, diff it against the
upstream tag (`gh api repos/<upstream>/compare/...` or a local clone) and
hunt the diff first. Forks inherit the upstream's known issues. Check
whether the upstream's own fixes were applied.

Every leaf here builds on the evm leaves: oracle, math-accounting and
mev-ordering findings usually show up through a DeFi mechanism. When a leaf
says "see X", load X's NODE.md only if it isn't already DONE in REPO.md.
