---
name: web3/evm/external-calls-tokens
when: contract handles arbitrary or listed ERC20/721/1155 tokens, sends ETH, uses low-level call/staticcall, loops over external calls, or integrates other protocols
---

# External calls and token quirks

Goal: break the protocol with a token or callee that behaves differently
from what the code assumes. Also freeze funds by making a call revert.

## Hunt: list which tokens can enter (fixed list, admin-listed, or anyone)

1. **Weird ERC20s** (reference: github.com/d-xo/weird-erc20):
   - no return value (USDT, BNB): `IERC20.transfer` reverts on decode, so
     look for raw `transfer` without SafeERC20
   - returns false instead of reverting: return value unchecked
   - fee-on-transfer (STA, PAXG): credits `amount` instead of the balance
     delta
   - rebasing (stETH, AMPL, aTokens): stored balances drift from real ones
   - blacklists/pausable (USDC, USDT): a transfer to a blacklisted address
     reverts, which blocks a loop or a whole liquidation/withdraw queue
   - approve race and `approve` to non-zero reverting (USDT needs 0 first,
     `forceApprove`)
   - low/high decimals, `decimals()` missing, tokens with two addresses
     (TUSD), ERC777 hooks (see `reentrancy`), flash-mintable supply
2. **Unchecked low-level calls**: `.call` with the success flag ignored.
   A call to an address with no code succeeds silently (token not yet
   deployed on this chain, or a destroyed contract), so `safeTransfer`
   implementations that skip the `code.length` check "transfer" nothing
   (Solmate's SafeTransferLib skips it).
3. **DoS by revert or gas**: push payments in a loop (one reverting
   recipient blocks all). Unbounded arrays iterated in a mandatory path
   (attacker grows them cheaply). Return-bomb: a callee returns a huge
   `bytes`, and copying it OOGs the caller (use `excessivelySafeCall`).
   The 63/64 gas rule lets a relayer pass just enough gas for the outer call
   to succeed while an inner try/catch fails. `try/catch` that doesn't catch
   decode failures.
4. **ETH handling**: `msg.value` reused inside a loop or `multicall`
   (delegatecall multicall + payable means the same ETH is counted N times).
   Force-sent ETH (`selfdestruct`/coinbase) breaking `address(this).balance
   == x` checks. Refunds sent to `msg.sender` when the caller is a contract
   without `receive`.
5. **Integrations**: return values of external protocols trusted without
   checks (Curve `exchange` returns, Uniswap `amountOut`). Approvals left to
   routers after use. Max approvals to an upgradeable third-party contract.
   Assumptions about the callee's revert behavior when it pauses.
6. **NFTs**: `transferFrom` vs. `safeTransferFrom` to contracts. `ownerOf`
   reverting for burned IDs inside loops. ERC1155 batch callbacks.

## Tool assists

`slither --detect unchecked-transfer,unchecked-lowlevel,unchecked-send,
erc20-interface,calls-loop,msg-value-loop,arbitrary-send-erc20-permit`.
Mock tokens for tests: `forge install d-xo/weird-erc20` (test-only, in the
PoC project, never the target's manifests).

## False positives

The token list is fixed to known-good tokens and enforced on-chain (not
just documented). A DoS that only the reverting party suffers.
