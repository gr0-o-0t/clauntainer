---
name: web3/evm/defi/staking-rewards
when: stake/unstake, rewardPerToken/rewardPerTokenStored, notifyRewardAmount, gauges or emissions, epochs, vesting/lockups, ve-tokens, airdrops or points
---

# Staking and reward distribution

Invariant: rewards paid ≤ rewards funded. Each staker earns in proportion
to stake × time. No reward is claimable twice.

## Hunt

1. **Checkpoint before balance change** (the Synthetix
   `updateReward(account)` pattern): every path that changes a staked
   balance or total supply (stake, withdraw, transfer of the staked/receipt
   token, liquidation, slashing, migrate) must update the global index and
   the user's accrued rewards *first*. A transferable receipt token without
   the hook means you claim on balance you just received.
2. **notifyRewardAmount**: rate = amount / duration rounds to 0 for low-
   decimal tokens or long durations. Rewards added mid-period: leftover
   carried over correctly? Anyone can call it with dust to stretch the period
   and dilute the rate (griefing). Reward token == staking token, so
   `balanceOf` counts stakes as rewards.
3. **Empty pool periods**: rewards streamed while totalSupply == 0 are lost
   or go entirely to the first staker (a division by zero guard that skips
   the update but still advances `lastUpdateTime`).
4. **Snipe**: stake right before a distribution, claim, leave (see
   `mev-ordering`). Needs a lock/warmup or time-weighting to be safe.
5. **Multiple reward tokens**: an array of tokens unbounded or admin-
   appendable, where one reverting token (blacklist, paused) blocks
   claim/withdraw for all. Removing a token strands accrued rewards.
6. **Epochs and vesting**: epoch boundary off-by-one (claim for the
   current, unfinished epoch). Vesting cliff/linear math with
   timestamps before start. Early-exit penalties computed on the wrong
   amount. ve-token voting power after lock expiry (still counted).
   `increaseLock` past max.
7. **Gauges/bribes**: votes counted from the current balance instead of a
   snapshot, so the same tokens vote in many gauges via transfer.
   Bribes claimable by voters who left before the epoch ended.
8. **Merkle airdrops**: see `signatures` (leaf/inner node collision,
   claimed bitmap keyed wrongly).

## Invariant harness

Users stake/withdraw/transfer/claim with `vm.warp` steps, and the reward is
notified at random times. Assert total claimed ≤ total notified and
per-user claimed ≈ stake-time share (within rounding).
