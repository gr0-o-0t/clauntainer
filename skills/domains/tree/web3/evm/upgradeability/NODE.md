---
name: web3/evm/upgradeability
when: proxies or delegatecall — Initializable, UUPSUpgradeable, TransparentUpgradeableProxy, ERC1967, Beacon, Diamond/EIP-2535 facets, `delegatecall` in any contract, *Upgradeable imports
---

# Upgradeability and delegatecall

Goal: take over a proxy or its implementation, corrupt storage, or brick
funds.

## Hunt

1. **Uninitialized implementation**: the implementation's constructor lacks
   `_disableInitializers()`. Anyone calls `initialize` on the implementation.
   UUPS: then `upgradeToAndCall` to a contract that `selfdestruct`s, which
   bricks every proxy pointing at it (pre-Cancun; post-Cancun selfdestruct
   only clears in the creating tx, so check the chain's EVM version).
2. **UUPS `_authorizeUpgrade`**: empty or wrongly guarded. Missing in a
   subclass that overrides it. Implementation that drops UUPS support in v2
   (locks future upgrades).
3. **Storage layout collisions between versions**: run `forge inspect <C>
   storage-layout --json` on the old (tag/deployed) and new versions and diff
   slots. Look for reordered or inserted variables, changed types, removed
   `__gap` slots or a changed `__gap` size, and a new parent contract inserted
   in the inheritance chain. `slither-check-upgradeability . <Impl> --proxy-name
   <Proxy>` automates part of this. Deployed version:
   `cast storage <proxy> <slot> --rpc-url $RPC_URL` for spot checks.
4. **Proxy/implementation slot clashes**: a custom proxy storing the admin
   or implementation at slot 0..n instead of ERC-1967 slots. Diamond facets
   sharing storage without a namespaced layout (AppStorage / ERC-7201).
5. **Function selector clashes**: a transparent proxy with an admin function
   whose selector collides with an implementation function. Diamond `diamondCut`
   allowing selector overwrite (`cast sig` each function, look for duplicate
   4-byte selectors).
6. **Arbitrary delegatecall**: `delegatecall` to a user-supplied address or
   to data from a user (multicall in a contract holding funds/approvals, or
   "execute module" patterns). The callee runs with the caller's storage and
   balance.
7. **Initialization across versions**: `reinitializer(2)` not called in the
   upgrade script, leaving new variables at zero (fee = 0, oracle =
   address(0)). Constructors in upgradeable contracts set immutables only,
   so a storage write in a constructor never reaches the proxy.

## Tool assists

`slither --detect unprotected-upgrade,controlled-delegatecall,
delegatecall-loop`, `slither-check-upgradeability`, OpenZeppelin
`npx @openzeppelin/upgrades-core validate` on Hardhat artifacts.

## False positives

The implementation is initialized in the deploy script in the same tx (check
the script and the on-chain init tx). Storage diffs only in the appended
tail are safe.
