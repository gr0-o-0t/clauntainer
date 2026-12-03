---
name: web3
when: smart contracts or blockchain clients in the repo — *.sol, *.vy, *.move, Anchor.toml, programs/*/src/lib.rs with solana_program/anchor_lang, cosmwasm_std, foundry.toml, hardhat.config.*, or a dApp/bot whose package.json pulls ethers/viem/web3/@solana/web3.js
---

# web3 — triage

## Detect (fill REPO.md "Input surfaces" from this)

```bash
cd audits/<repo>/src
rg --files | rg -c '\.sol$'; rg --files | rg -c '\.vy$'; rg --files | rg -c '\.move$'
rg -l 'anchor_lang|solana_program' -g 'Cargo.toml' -g '*.rs' | head
rg -l 'cosmwasm_std|cosmos-sdk' -g 'Cargo.toml' -g 'go.mod' | head
ls foundry.toml hardhat.config.* Anchor.toml Move.toml 2>/dev/null
```

Audit scope = the contracts that get deployed. Exclude `lib/`, `node_modules/`,
`test/`, `script/`, `mocks/` and vendored OpenZeppelin/solmate (note their
versions; known bugs in a pinned version are dependency leads). If the README
or `audits/` folder names a commit, a deployment or earlier audit reports,
read the reports' findings lists first. Fixed issues there are regression
targets, and acknowledged ones are not new.

## Threat model (write it into ROLES.md)

Assets are on-chain value (tokens, shares, debt, rewards, governance power)
plus the protocol's invariants (solvency, total supply equals the sum of
balances, debt ≤ collateral × LTV). Roles:
- **anyone / attacker EOA or contract**: can call every external function in
  any order, in one transaction, with flash-loaned capital (assume unlimited
  capital for one tx where Aave/Balancer/Uniswap flash loans exist on the chain)
- **users / LPs / borrowers**: what the docs promise each of them
- **privileged roles** (owner, admin, guardian, keeper, oracle updater,
  multisig): list each role and its powers. Abuse by a trusted admin is
  out of scope unless the docs say the role is restricted (timelock, caps).
  Then exceeding the cap *is* a finding.
- **block producer / MEV searcher**: reorders, inserts and censors txs in a
  block. Sequencer on L2s.

Gain = "before: <role> cannot move/mint/lock X; after: <role> can". Loss of
funds, permanent freeze of funds, insolvency and governance takeover rank
high. Griefing that only costs the attacker gas ranks low.

## Children — pick by what the code is

- `evm` for Solidity/Vyper. Most targets. Its subtree holds the bug-class leaves.
- `solana`, `move`, `cosmos` for those runtimes (single leaves for now)
- `cross-chain` if anything sends or receives messages across chains
  (bridges, LayerZero/CCIP/Wormhole/Axelar/Hyperlane, L1↔L2 messengers)
- `offchain` for keepers, relayers, indexers, signers and dApp frontends
  that hold keys or build transactions

A DeFi protocol usually needs `evm` + `evm/defi/<type>` + `offchain` (its
keeper or oracle bot).

## Calibration

Replay 2–3 public incidents with the same shape as the target (DeFiHackLabs:
`gh api repos/SunWeb3Sec/DeFiHackLabs/contents/src/test` lists fork PoCs by
date). Check that the lab reproduces them, the same way the audit skill
calibrates on CVEs. For forks of known protocols (Compound, Uniswap v2/v3,
Aave, Yearn), diff against the upstream tag first. Bugs usually sit in the
changed lines.
