---
name: web3/solana
when: Solana programs — Anchor.toml, anchor_lang/solana_program/pinocchio in Cargo.toml, #[program], entrypoint!, AccountInfo, invoke/invoke_signed
---

# Solana programs

In Solana, the caller passes every account in. Most bugs are a program
trusting an account it never validated.

## Setup

```bash
need cargo solana anchor     # nixpkgs: solana-cli, anchor (check `nix search nixpkgs anchor`)
anchor build || cargo build-sbf
anchor test --skip-local-validator   # or the project's test command
```

PoC: a test in the project's framework (Anchor TS test, `solana-program-test`,
LiteSVM or Mollusk in Rust) that builds the attacker's instruction with
attacker-chosen accounts. The attack phase signs only with attacker keys.
Fork mainnet state with `solana-test-validator --clone <acct> --url
mainnet-beta` when needed.

## Hunt: for every instruction, for every account, ask

1. **Signer check**: does an authority account have to sign? (`Signer<'info>`,
   `is_signer`). Missing = anyone acts as the authority.
2. **Owner check**: is the account owned by the expected program?
   (`Account<'info, T>` checks it. `AccountInfo`/`UncheckedAccount` doesn't.
   Every `/// CHECK:` comment is a lead.) A fake account with crafted data
   passes otherwise.
3. **Type cosplay**: two account types with the same layout and no
   discriminator check (native programs), so a `User` account is passed as a
   `Config`.
4. **Relationship checks**: `has_one`, `constraint = a.key() == b.owner`,
   token account `mint`/`owner` matching the expected ones. A user passes
   their own vault/token account in place of the protocol's, or another
   user's position.
5. **PDAs**: seeds that don't include the user (shared PDA across users),
   bump not canonical (`find_program_address` vs. a user-supplied bump), PDA
   collisions between different account kinds with overlapping seed
   prefixes.
6. **CPI**: `invoke` to a program id taken from accounts without checking it
   (arbitrary CPI: a fake token program). Signer privileges forwarded to an
   untrusted program via `invoke_signed`. Account data not reloaded after a
   CPI (`ctx.accounts.x.reload()` missing, so stale balances).
7. **Account lifecycle**: closing accounts without zeroing data or
   transferring all lamports correctly (revival within the same tx).
   `init_if_needed` reinitialization. Rent-exemption assumptions. Duplicate
   mutable accounts passed twice (same account as `from` and `to`).
8. **Arithmetic**: release builds wrap on overflow unless
   `overflow-checks = true` in Cargo.toml's `[profile.release]`. Check it,
   then check every `+ - *` on amounts, `as u64` casts and decimals between
   mints.
9. **Token-2022**: transfer hooks, transfer fees, confidential transfers,
   permanent delegate, and close authority on mints the program accepts
   (the Solana form of `evm/external-calls-tokens`).
10. **Oracles**: Pyth/Switchboard account not checked to be the expected
    feed, staleness/confidence unchecked (see `evm/oracle` for the logic).

DeFi logic (lending, AMM, vaults, staking) follows the same invariants as
`web3/evm/defi/*`. Load those leaves for the mechanism checklist and ignore
the EVM-specific tooling.
