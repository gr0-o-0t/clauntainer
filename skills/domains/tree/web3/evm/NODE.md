---
name: web3/evm
when: Solidity (*.sol) or Vyper (*.vy) contracts in scope; foundry.toml, hardhat.config.*, brownie-config.yaml or ape-config.yaml
---

# EVM — setup, lanes, PoC format

## Toolchain (once per workspace)

```bash
need forge=foundry anvil=foundry cast=foundry solc   # Foundry from nixpkgs
uv tool install slither-analyzer                     # also gives slither-check-upgradeability
need aderyn || cargo install aderyn                  # second static analyzer, low noise
need echidna                                         # property fuzzer (or medusa)
uv tool install halmos                               # symbolic tests, reuse forge tests
```

Build exactly as the project does. Foundry: `forge build`. Hardhat:
`npm ci && npx hardhat compile`, then `forge build` only if the project also
has foundry.toml. Record the command in REPO.md. Run the project's own tests
first: `forge test -q | tail -20`. A green suite is the base you write PoCs in.

## Static lanes (raw output to raw/, never cat it)

| lane | command | notes |
|---|---|---|
| slither | `slither . --exclude-dependencies --json raw/slither.json` | triage with `jq '.results.detectors[] \| select(.impact=="High" or .impact=="Medium") \| .check' raw/slither.json \| sort \| uniq -c` |
| aderyn | `aderyn . -o raw/aderyn.md` | |
| semgrep | `git clone --depth 1 https://github.com/Decurity/semgrep-smart-contracts ~/.cache/semgrep-sc` then `semgrep --config ~/.cache/semgrep-sc/solidity --json -o raw/semgrep-sol.json .` | Decurity rules, many written from real exploits |
| storage | `forge inspect <C> storage-layout --json` per upgradeable contract | used by `upgradeability` |

Slither's reentrancy-benign/events, naming, solc-version, low-level-calls and
assembly findings are almost always noise. Static tools rarely find the bugs
that matter here (logic, accounting, oracles). Use them for coverage and spend
the time on the leaves.

## Map before hunting (REPO.md)

- Entry points: `slither . --print function-summary` or
  `forge inspect <C> abi`. List the external/public state-changing functions
  and the role that can call each.
- Value flows: every `transfer`, `transferFrom`, `call{value:}`, `mint`,
  `burn`, and every write to a balance/shares/debt mapping.
- Invariants: write 3–6 in plain words (e.g. "sum of user shares ==
  totalSupply", "vault assets ≥ total redeemable"). Each one is an Echidna/
  Foundry invariant target and a lens for the leaves.

## Leaves: take every one whose signs appear

`access-control`, `reentrancy`, `external-calls-tokens` and `math-accounting`
apply to almost every protocol. Take `oracle`, `signatures`, `upgradeability`
and `mev-ordering` only on their signs. The `defi` subtree is by protocol type.

## PoC format: a Foundry test, against a fork when deployed

`poc/C-01/poc.t.sol` in a scratch Foundry project under `poc/C-01/` that
imports the target from `../../src` (remappings), or a fork test:

```solidity
contract C01 is Test {
    function setUp() public {
        vm.createSelectFork(vm.envString("RPC_URL"), BLOCK);  // pin the block
        // fixtures: deploy/configure as the real deployer would (allowed here)
    }
    function test_C01() public {
        uint256 before = token.balanceOf(attacker);
        // --- ATTACK ---
        vm.startPrank(attacker);   // only the attacker's own address
        ...
        assertGt(token.balanceOf(attacker), before + PROFIT_FLOOR);
    }
}
```

`exploit.sh` runs `forge test --mt test_C01 -vvv` and exits non-zero on
failure. Attack-phase rules (put these lines in `lab-helpers.txt` so
`evidence.py check-poc` enforces them): `vm.store`, `vm.etch`,
`vm.mockCall`, `deal(`, and one `vm.prank(<name>` / `vm.startPrank(<name>`
line per privileged address variable in the PoC (`vm.prank(owner`,
`vm.startPrank(admin`). Capital comes from a real flash loan on the fork, or from
`deal` in setUp with the amount stated as an attacker assumption. `vm.warp`/
`vm.roll` are fine. Time passing is not a privilege. Without RPC access
(firewall), deploy locally in setUp with the protocol's own deploy script.
Fork RPC: `RPC_URL` from the user, or a public endpoint (allowlist its host
when `CLAUNTAINER_FIREWALL=1`).

Show impact in numbers: attacker profit or victim loss in tokens and USD
at the fork block.
