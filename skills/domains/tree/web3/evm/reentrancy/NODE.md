---
name: web3/evm/reentrancy
when: external calls before state updates — .call{value:}, transfer/safeTransfer of ERC777/ERC721/ERC1155 (hooks), safeMint, callbacks, or view functions read by other protocols (read-only reentrancy)
---

# Reentrancy

Goal: re-enter while state is half-updated and act on the stale state.

## Hunt

List every external call site (`slither . --print call-graph`, or `rg -n
'\.call\{|\.transfer\(|safeTransfer|safeMint|_safeMint|onERC|tokensReceived|\.delegatecall'`).
For each, write down which storage is still stale at that point
(checks-effects-interactions order).

1. **Classic / same function**: state is written after the call. Look for a
   missing `nonReentrant`.
2. **Cross-function**: function A is guarded but makes the call before
   updating state, and function B (unguarded, or under a different lock)
   reads that state. Typical: withdraw → re-enter `transfer`/`borrow`/
   `claim`. `nonReentrant` on only some functions is the main sign.
3. **Cross-contract**: contract X calls out, the attacker re-enters contract
   Y of the same protocol, and Y reads X's stale state. Separate lock per
   contract means no protection.
4. **Read-only**: a `view` function (`getPrice`, `getVirtualPrice`,
   `convertToAssets`, `totalAssets`) returns inconsistent values during
   another contract's callback. Victims are *other* protocols reading it as
   an oracle (the Curve `get_virtual_price` + ETH pool class). Check both
   directions: does the target read such views from Curve/Balancer during
   callbacks, and do the target's own views stay consistent when read
   mid-operation?
5. **Token hooks**: ERC777 `tokensReceived`/`tokensToSend`, ERC721/1155
   `onERC...Received`, and `_safeMint` give a callback to the receiver. Any
   token whose list is open (user-supplied token address) may have hooks.
   ETH sends to user-supplied addresses do too.
6. **Locks that don't hold**: a custom lock reset in the wrong branch, a
   lock stored in a separate proxy's storage, transient-storage
   (`tstore`) locks not cleared, or `nonReentrant` on an `internal` function
   that is reached through a different unguarded entry.

## Tool assists

`slither --detect reentrancy-eth,reentrancy-no-eth,reentrancy-balance`
(skip `-benign`/`-events`). For read-only reentrancy, slither won't help:
list view functions used as prices by integrators.

## PoC shape

An attacker contract whose receive/hook re-enters, profit asserted in
`test_*`. For read-only reentrancy, show the victim protocol (or a minimal
victim using the view the same way the protocol's own integrations do)
mispricing during the callback.

## False positives

`transfer`/`send` with a 2300 gas stipend can't re-enter state-changing paths
(don't rely on this post-EIP-1884 for anything else). A call to a trusted,
fixed token (WETH, USDC) has no hook. CEI fully respected with no stale reads
is fine even without `nonReentrant`.
