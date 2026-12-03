---
name: web3/evm/access-control
when: any contract with external state-changing functions; onlyOwner/onlyRole/AccessControl/Ownable, initialize(), custom auth modifiers or msg.sender checks
---

# Access control

Goal: some role reaches a state change that ROLES.md says it must not.

## Hunt

1. **Unguarded privileged functions.** List every external/public
   non-view function: `slither . --print modifiers` and `--print
   vars-and-auth`. Flag any function that writes a privileged variable
   (owner, fee, oracle, treasury, implementation, paused, allowlists, rates) or
   moves protocol funds without a check. `internal` helpers wrongly marked
   `public` count too (often `_mint`/`_update` copies).
2. **Initializers.** `initialize`/`init`/`setUp` callable by anyone. Missing
   `initializer` modifier. Re-initializable via `reinitializer(n)` misuse.
   Implementation contract left uninitialized (`_disableInitializers()`
   absent in the constructor), so anyone can take ownership of the
   implementation, which matters when the implementation can `delegatecall`
   or `selfdestruct` (see `upgradeability`). Front-run of deploy-then-init in
   two txs: check the deploy scripts.
3. **Wrong subject.** `tx.origin` for auth (phishing via an intermediate
   contract). Checking `msg.sender` in a function reached via a router/
   multicall/forwarder that is itself privileged (ERC-2771 `_msgSender()`
   with a trusted forwarder plus `msg.data` suffix spoofing in multicall,
   the 2023 thirdweb class). Callback functions (`onFlashLoan`,
   `uniswapV3SwapCallback`, `onERC721Received`) that don't check the caller
   is the expected pool *and* that this contract initiated the operation.
4. **Parameter-controlled authority.** Functions that take `from`/`owner`/
   `account`/`receiver` and act on it without
   `require(from == msg.sender || allowance)`. Arbitrary `target.call(data)`
   with user-supplied target/data from a contract holding approvals (drains
   every user who approved it: the "arbitrary call" class behind many
   router/aggregator hacks).
5. **Role plumbing.** `grantRole` admin set to a role anyone holds. Default
   admin never renounced or handed to an EOA when docs say timelock.
   Two-step ownership missing where docs promise it. Pausable functions that
   don't check `whenNotPaused` on every path (deposit paused, but
   `depositFor`/`mint` not).
6. **Signature/merkle gates** are in `signatures`.

## Tool assists

`slither --detect arbitrary-send-eth,arbitrary-send-erc20,suicidal,
unprotected-upgrade,tx-origin,controlled-delegatecall`. A Foundry fuzz test
where `vm.prank(randomAddr)` calls each mutating function and asserts that
privileged state is unchanged finds missing guards fast.

## False positives

- Functions that are meant to be permissionless (keeper `harvest`,
  `liquidate`, `poke`). Check the docs, then check that being permissionless
  can't be timed for profit (that belongs in `mev-ordering`).
- Admin abuse when the admin is trusted by design (see web3 NODE threat model).
