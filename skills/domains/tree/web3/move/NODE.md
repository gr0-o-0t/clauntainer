---
name: web3/move
when: Move modules — Move.toml, *.move, `module 0x..::name`, sui::/aptos_framework:: imports
---

# Move (Sui, Aptos)

Move's resource types stop asset duplication and forged balances. Bugs move
up a level: abilities, capabilities, object ownership, arithmetic and
business logic.

## Setup

```bash
need sui        # or: need aptos   (nixpkgs names; check `nix search nixpkgs sui`)
sui move build && sui move test        # aptos move compile / aptos move test
```

PoC: a `#[test]` (or `test_scenario` on Sui) in a separate test module, where
the attack phase uses only the attacker's address and objects it really
owns or can obtain.

## Hunt

1. **Abilities**: a struct representing value or authority with `copy` or
   `drop` (duplicated or silently discarded: a "hot potato" flash-loan
   receipt with `drop` lets the borrower skip repayment). A capability with
   `store` that can be transferred out to anyone via `public_transfer`.
2. **Capability checks**: admin functions taking `&AdminCap` are safe only if
   the cap can't be minted elsewhere. Look for a `public fun` that creates or
   returns one, or functions that should take the cap but don't.
   `public(friend)`/`public(package)` exposure: who are the friends?
3. **Visibility**: `public` functions that should be `entry`-only or
   package-only. On Sui, `public` functions are composable by any PTB, so an
   internal helper exposed as `public` is callable mid-transaction with
   attacker objects.
4. **Object ownership (Sui)**: shared objects mutable by anyone. Check
   every `&mut` function on a shared object for access checks. Objects that
   are wrapped/unwrapped losing the owner check. Dynamic fields keyed by
   user input colliding.
5. **Signer use (Aptos)**: functions taking `&signer` but acting on another
   address's resources. `move_to`/`borrow_global_mut` on an address the
   caller passes. Resource accounts and SignerCapability storage.
6. **Arithmetic**: Move aborts on overflow, but not on precision loss or
   on shifts (`<<` doesn't abort on overflow: the Cetus 2025 class, where
   a `checked_shlw` bug led to a huge loss). Division rounding (see
   `evm/math-accounting` for the checklist; it carries over).
7. **Generic type confusion**: `fun deposit<T>(pool: &mut Pool, coin:
   Coin<T>)` without checking that `T` matches the pool's type
   (`type_name::get<T>()`), so a worthless coin is deposited for a valuable
   one.
8. **Oracles, flash loans, DeFi logic**: see `evm/oracle` and the
   `evm/defi/*` leaves for the mechanisms.
