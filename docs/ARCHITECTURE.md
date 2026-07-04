# Architecture

This document expands on the [README's Architecture section](../README.md#architecture)
with the reasoning behind each module and how they compose.

## Module inventory

| Module | Path | Provides | Depends on |
|---|---|---|---|
| `Ownable` | `src/access/Ownable.sol` | Single-owner access, two-step transfer | — |
| `AccessControl` | `src/access/AccessControl.sol` | Multi-role access, per-role admin hierarchy | — |
| `Pausable` | `src/utils/Pausable.sol` | Emergency-stop state machine | — |
| `ReentrancyGuard` | `src/utils/ReentrancyGuard.sol` | Per-contract reentrancy lock | — |
| `RateLimiter` | `src/utils/RateLimiter.sol` | Keyed, fixed-window throughput cap | — |
| `TimelockController` | `src/utils/TimelockController.sol` | Delayed, cancellable, role-gated execution | `AccessControl` |
| `ExampleVault` | `src/examples/ExampleVault.sol` | Worked example | `Ownable`, `AccessControl`, `Pausable`, `ReentrancyGuard` |

Every module except `TimelockController` (which builds its role gating on
top of `AccessControl` deliberately, rather than re-deriving its own) is
independent of the others. This is intentional: a contract should be able
to pick exactly the primitives it needs — e.g. `AccessControl` +
`RateLimiter` without `Pausable` — rather than being forced into a single
monolithic base contract.

## Why each module is scoped the way it is

- **`Ownable` vs. `AccessControl`** — these are not a "simple vs. advanced"
  pair to pick one from; they answer different questions. `Ownable`
  answers "is there a single, rarely-used, high-trust address for
  break-glass actions?" `AccessControl` answers "are there many
  addresses that need different, possibly-overlapping day-to-day
  permissions?" `ExampleVault` uses both because it has both kinds of
  need simultaneously (see its own NatSpec for the specific mapping of
  role → responsibility).

- **`Pausable` and `ReentrancyGuard` are safety primitives, not access
  control** — they don't decide *who* can act, only *when* (paused or
  not) and *how many times reentrantly* (never, for a guarded function).
  This is why both expose their state-mutating functions as `internal`:
  authorization is composed in by whatever access control module the
  inheriting contract already uses.

- **`RateLimiter` is a second, independent layer of defense** — it
  assumes the access control layer might already be compromised (a
  phished operator key, a bug in a role check) and caps blast radius
  regardless. This is why it's designed to be trivially composable with
  *any* access control scheme: it doesn't know or care who called it,
  only what key and amount were presented.

- **`TimelockController` is the one module that depends on another**
  because a timelock's roles (`PROPOSER_ROLE`/`EXECUTOR_ROLE`/
  `CANCELLER_ROLE`) are exactly the kind of multi-holder, differentiated
  permission set `AccessControl` exists to provide — reimplementing
  role management inside the timelock itself would duplicate exactly the
  logic this toolkit exists to centralize.

## Composition patterns

**Minimal vault (this toolkit's own example):**
```
ExampleVault
├── Ownable            — emergency sweep only
├── AccessControl      — OPERATOR_ROLE, PAUSER_ROLE
├── Pausable           — halts deposit/withdraw
└── ReentrancyGuard    — guards withdraw + emergencySweep
```

**Governed treasury (not yet built, illustrative):**
```
Treasury
├── AccessControl          — SPENDER_ROLE, GOVERNOR_ROLE
├── RateLimiter             — caps SPENDER_ROLE throughput per day
TimelockController          — GOVERNOR_ROLE actions must clear a delay
└── (Treasury calls schedule()/execute() on the TimelockController
    instead of acting immediately)
```

## Testing architecture

- **Unit tests** (`test/access/*.t.sol`, `test/utils/*.t.sol`,
  `test/examples/*.t.sol`) — one file per module, each with a minimal
  harness contract exposing the module's `internal` functions where
  needed (see any harness's NatSpec for why).
- **Invariant tests** (`test/invariant/`) — a handler contract
  (`ExampleVaultHandler.t.sol`) exposes a bounded, curated action surface
  over `ExampleVault`; `ExampleVaultInvariant.t.sol` asserts solvency
  properties after every call in long randomized sequences. See that
  handler's NatSpec for why `emergencySweep` is deliberately excluded.
- **Static analysis** — Slither runs in CI (`.github/workflows/ci.yml`)
  against everything under `src/`.
