# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project intends to follow [Semantic Versioning](https://semver.org/) once
the first tagged release ships.

## [Unreleased]

Nothing yet.

## [0.4.0] - Phase 4

### Added
- `src/utils/RateLimiter.sol` — generic, keyed, fixed-window rate limiter
  (`_setRateLimit` / `_consumeRateLimit`) for capping throughput
  independently of access control.
- `src/utils/TimelockController.sol` — role-gated timelock
  (`PROPOSER_ROLE` / `EXECUTOR_ROLE` / `CANCELLER_ROLE`) with
  self-administered delay updates and predecessor-based operation
  ordering.
- Unit + fuzz tests for both new modules.

## [0.3.0] - Phase 3

### Added
- `src/utils/Pausable.sol` — reusable emergency-stop primitive.
- `src/utils/ReentrancyGuard.sol` — reusable reentrancy guard.
- Handler-based invariant test suite for `ExampleVault`
  (`test/invariant/`), checking vault solvency across long randomized
  call sequences.
- Direct unit test suite for `ExampleVault`
  (`test/examples/ExampleVault.t.sol`), including explicit "seam"
  tests proving each role/owner boundary can't be crossed.

### Changed
- `ExampleVault` refactored to inherit `Pausable` and `ReentrancyGuard`
  instead of hand-rolling pause state and relying solely on
  checks-effects-interactions ordering for `withdraw`.

## [0.2.0] - Phase 2

### Added
- Unit + fuzz test suites for `Ownable` (`test/access/Ownable.t.sol`)
  and `AccessControl` (`test/access/AccessControl.t.sol`).
- `SECURITY.md` vulnerability disclosure policy.

## [0.1.0] - Phase 1

### Added
- Repository scaffolding: `foundry.toml`, `remappings.txt`,
  `.gitignore`, `LICENSE` (MIT), `.env.example`.
- `src/access/Ownable.sol` — single-owner access control with two-step
  ownership transfer.
- `src/access/AccessControl.sol` — multi-role access control with
  configurable per-role admin hierarchy.
- `src/examples/ExampleVault.sol` — worked example combining both
  access modules.
- CI workflow (`forge fmt`, `forge build`, `forge test`,
  `forge test --ffi`, `forge coverage`, `slither`).
- `README.md`, `CONTRIBUTING.md`.
