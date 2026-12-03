---
name: web3/evm/defi/governance
when: Governor/GovernorBravo, propose/castVote/execute, quorum, TimelockController, delegate/getPastVotes/ERC20Votes, multisig or DAO-controlled admin
---

# Governance

Goal: pass, block or execute a proposal without the voting power the
rules require, or bypass the timelock.

## Hunt

1. **Vote weight source**: weight read at the current block (`balanceOf`,
   `getVotes`) instead of a past snapshot (`getPastVotes(proposalSnapshot)`).
   That allows flash-loaned votes (the Beanstalk class: borrow, vote,
   execute in one tx). The snapshot is taken at proposal creation in the
   same block the proposer can manipulate. Supply checkpoints vs. vote
   checkpoints out of sync on mint/burn.
2. **Delegation**: votes double-counted when delegating then transferring.
   Delegation by signature (see `signatures`). Vote weight from
   staked/locked derivatives counted twice (wallet + staking contract).
3. **Quorum and thresholds**: quorum computed from current supply (the
   attacker mints/burns to move it). Proposal threshold checked only at
   proposal time (cancel/keep-alive rules). `votingDelay` = 0 plus
   `votingPeriod` short, so a proposal passes before anyone reacts.
4. **Execution**: `execute` callable before the timelock delay or
   re-executable. Arbitrary calldata executed by the timelock that has
   admin over itself (changing its own delay to 0). Proposal `targets`
   changed between vote and execute (hash covers them?). An emergency or
   guardian path that skips the timelock without the cap the docs claim.
5. **Cancel/veto**: anyone can cancel others' proposals. The guardian veto
   is impossible to remove even when the docs say it sunsets.
6. **Treasury access**: the governance-controlled treasury callable through
   another privileged role that governance doesn't control.

## PoC shape

A fork test that flash-borrows or buys votes, creates and votes on a
proposal, warps through the delays honestly (`vm.roll`/`vm.warp` are fine),
and executes. Impact = what the executed calldata transfers or controls.
