---
name: web3/cross-chain
when: messages or assets cross chains — bridge contracts, lzReceive/_lzReceive, ccipReceive, Wormhole VAAs (parseAndVerifyVM), Axelar/Hyperlane handlers, L1↔L2 messengers (CrossDomainMessenger, Arbitrum inbox/outbox), IBC, relayer/guardian sets
---

# Cross-chain messaging and bridges

Bridges hold the largest pools in web3 and account for the largest
historical losses. Invariant: every unit minted or released on the
destination was locked or burned on the source exactly once, by a message
the source really sent.

## Hunt

1. **Message authentication**: the receiver checks *both* the caller
   (endpoint/messenger contract) and the *source* (source chain id + the
   sender contract on that chain). Missing the second means anyone on any
   chain can send a message through the real endpoint. For L1↔L2
   messengers: `msg.sender == messenger` *and*
   `messenger.xDomainMessageSender() == trustedRemote`.
2. **Proof/signature verification**: a guardian/validator signature
   threshold computed against a set the attacker can influence. A
   verification function that can be passed a fake "verified" account or
   precompile (the Wormhole 2022 Solana `sysvar` class). Merkle roots
   accepted as zero or default (the Nomad 2022 class: `acceptableRoot[0]
   == true` after an upgrade). Validator keys held by few parties (Ronin,
   Harmony): note it as a trust assumption.
3. **Replay**: message id/nonce marked consumed before or after execution,
   on every path including failure/retry. Same message replayable on
   another destination chain (chain id not in the hashed payload).
4. **Payload decoding**: amounts with different decimals per chain.
   Recipient address encoding (bytes32 vs. address, non-EVM formats)
   truncated or unchecked. Token mapping (source token → destination token)
   attacker-registrable, so a fake token on the source mints the real one
   on the destination.
5. **Failure handling**: a failed destination execution that is neither
   retryable nor refundable (funds stuck), or retryable by anyone with
   different parameters. Ordered channels blocked by one failing message
   (LayerZero blocking mode: one poisoned message DoSes the pathway). Gas
   limits for destination execution set by the user too low on purpose to
   force a failure path.
6. **Rate limits and pause**: limits per token, but not per aggregated
   value. Pause on only one side. Admin-settable trusted remotes with no
   timelock (note the trust, flag only if it contradicts the docs).
7. **Off-chain components**: relayer and oracle code deciding what counts
   as final (reorg depth too shallow, especially on PoW/fast-finality
   L2s). See `offchain`.

## PoC shape

Usually two forks or two local chains are needed. Simulate the source side
by constructing exactly the message bytes the source contract would emit
(or that an attacker can make it emit), then deliver it through the real
endpoint path (`vm.prank(endpoint)` is the *endpoint's* legitimate role,
allowed only if the attacker can make the real endpoint deliver that message,
so show how).
