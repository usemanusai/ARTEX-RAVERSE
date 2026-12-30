---
name: smart-contract-security
description: Invoke this skill when auditing EVM/Solidity smart contracts — reentrancy, access control, arithmetic, oracle and flash-loan manipulation, upgradeability and proxy pitfalls — with static analysis, symbolic execution and fuzzing, plus on-chain analysis. Strictly for authorized audits on local forks or testnets.
---

# Smart-contract security (EVM/Solidity)

Authorized audits only, on contracts and addresses named in the written scope. **Submitting any transaction that changes state — deploying, calling a mutating function, or interacting with a live mainnet contract — is STATE-CHANGING and requires explicit authorization.** Default to a local fork (anvil/hardhat) or a testnet; never execute an exploit against mainnet funds. Keep an audit trail of every contract, commit and test run.

## Scope and boundaries

- In scope: the contract source/bytecode in scope, its dependencies, and read-only on-chain state.
- Out of scope unless authorized: mainnet transactions, front-running real users, interacting with contracts outside the scope, draining or "white-hat rescuing" funds.
- Reproduce findings against a pinned fork block so results are deterministic and no live state is touched.

## Workflow

1. **Set up a deterministic environment.** Pin the compiler version; fork the target chain at a fixed block (`anvil --fork-url <rpc> --fork-block-number N`) or load the sources into Foundry/Hardhat. Record addresses and block.
2. **Static analysis first.** Run `slither` for the fast pass — reentrancy, unchecked calls, access-control gaps, shadowing, uninitialized storage, dangerous delegatecall. Triage its output before deeper work.
3. **Manual review of the high-risk patterns.** Checks-effects-interactions ordering (reentrancy, incl. read-only reentrancy), access control on privileged functions and initializers, proxy/upgrade storage-layout collisions, arithmetic and rounding, `tx.origin` auth, signature replay (missing nonce/chainid), and oracle trust.
4. **Economic / DeFi logic.** Model oracle manipulation and flash-loan attacks: can a single-transaction price move or borrowed capital break an invariant (collateral, AMM pricing, reward accounting)?
5. **Symbolic + fuzz.** Use `mythril`/`halmos` for symbolic checks and `echidna` or Foundry invariant/fuzz tests to break stated invariants with generated inputs.
6. **Prove each finding** with a failing test on the fork, then write the fix and re-run.

## Tooling

- Static: `slither`, `solhint`, `4naly3er`.
- Symbolic/formal: `mythril`, `halmos`, `certora` (if licensed).
- Fuzz/invariant: `echidna`, `foundry` (`forge test`, invariant testing), `medusa`.
- Environment/on-chain: `foundry` (`anvil`, `cast`), `hardhat`, a forking RPC; `cast call`/block explorers for read-only on-chain analysis.

## Evidence and reporting

- Each finding: contract:line, category (reentrancy, access control, oracle, arithmetic, upgradeability, DoS), severity by impact × likelihood, and a runnable PoC test against the pinned fork.
- State the fix concretely (e.g. add `nonReentrant`, move state updates before external calls, use TWAP/multi-source oracle) and show the test passing after it.
- Never publish a working mainnet exploit; keep PoCs scoped to the fork.

## Safety / OPSEC

- Keep RPC keys and any funded test keys in environment placeholders, never in committed files.
- Do not broadcast transactions to mainnet from audit tooling; confirm the RPC target before every `cast send`.
- Clean up deployed test contracts on shared testnets where possible and record them in the audit log.
