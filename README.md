# Solidity Security Toolkit

[![CI](https://github.com/ayushmann79/solidity-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ayushmann79/solidity-security-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Foundry](https://img.shields.io/badge/built%20with-Foundry-black.svg)](https://getfoundry.sh/)
[![Solidity](https://img.shields.io/badge/solidity-0.8.26-363636.svg)](https://docs.soliditylang.org/en/v0.8.26/)
[![npm](https://img.shields.io/badge/npm-%40security--toolkit%2Fcontracts-cb3837.svg)](https://www.npmjs.com/package/@security-toolkit/contracts)

A reusable, audited-as-it-grows library of Solidity security primitives —
access control, ownership, pausability, reentrancy protection, rate
limiting, and timelocked execution — plus the unit, fuzz, and
handler-based invariant test suites that prove each one behaves correctly
under adversarial conditions.

This is **not** an application. It's infrastructure: the kind of small,
composable, heavily-tested building blocks that get inherited by real
contracts, so that access-control and safety logic — some of the most
common sources of smart contract exploits — is written once, reviewed
thoroughly, and reused with confidence instead of reimplemented (and
re-risked) per project.

> **Status:** All five roadmap phases complete. See [Roadmap](#roadmap)
> and [`CHANGELOG.md`](./CHANGELOG.md) for what shipped in each.

## Installation

Requires [Foundry](https://getfoundry.sh/).

```bash
# Install Foundry if you don't have it yet
curl -L https://foundry.paradigm.xyz | bash
foundryup

# Clone and set up this repo
git clone https://github.com/ayushmann79/solidity-security-toolkit.git
cd solidity-security-toolkit
forge install
forge build
```

To use the toolkit as a dependency in your own Foundry project:

```bash
forge install ayushmann79/solidity-security-toolkit
```

Then add a remapping in your `remappings.txt`:

```text
security-toolkit/=lib/solidity-security-toolkit/src/
```

Or, if your project uses an npm-based workflow (e.g. Hardhat):

```bash
npm install @security-toolkit/contracts
```

## Quick Start

```bash
forge build          # compile everything
forge test           # run the full test suite (unit + fuzz + invariant)
forge test --ffi     # run tests that require FFI
forge coverage       # generate a coverage report
forge fmt            # format all Solidity files
slither .            # run static analysis
```

## Example Usage

Inherit `Ownable` for a single privileged admin, `AccessControl` for
many roles held by many accounts, `Pausable` for an emergency stop,
`ReentrancyGuard` for external-call safety, `RateLimiter` for throughput
caps, and/or `TimelockController` for delayed execution — mix only what
you need. See [`src/examples/ExampleVault.sol`](./src/examples/ExampleVault.sol)
for a complete worked example combining four of them.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Ownable} from "security-toolkit/access/Ownable.sol";
import {AccessControl} from "security-toolkit/access/AccessControl.sol";
import {Pausable} from "security-toolkit/utils/Pausable.sol";
import {ReentrancyGuard} from "security-toolkit/utils/ReentrancyGuard.sol";

contract MyProtocol is Ownable, AccessControl, Pausable, ReentrancyGuard {
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    constructor(address initialOwner, address initialAdmin)
        Ownable(initialOwner)
    {
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
    }

    function rebalance() external onlyRole(OPERATOR_ROLE) whenNotPaused {
        // operator-only logic
    }

    function withdraw(uint256 amount) external whenNotPaused nonReentrant {
        // external-call-safe logic
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function upgradeCriticalParameter(uint256 value) external onlyOwner {
        // rare, high-friction, owner-only logic
    }
}
```

Key API surface:

| Module | Grants/controls | Guard modifier |
|---|---|---|
| `Ownable` | `transferOwnership` + `acceptOwnership` | `onlyOwner` |
| `AccessControl` | `grantRole` (per role, admin-gated) | `onlyRole(ROLE)` |
| `Pausable` | `_pause` / `_unpause` (internal; you gate them) | `whenNotPaused` / `whenPaused` |
| `ReentrancyGuard` | n/a — pure call-safety | `nonReentrant` |
| `RateLimiter` | `_setRateLimit` / `_consumeRateLimit` (internal) | n/a — call `_consumeRateLimit` inline |
| `TimelockController` | `schedule` / `execute` / `cancel` | `onlyRole(PROPOSER_ROLE \| EXECUTOR_ROLE \| CANCELLER_ROLE)` |

## Architecture

```
      Access control                Safety                 Throughput
   ┌──────────────────┐      ┌───────────────────┐      ┌────────────────┐
   │   Ownable.sol     │      │   Pausable.sol     │      │ RateLimiter.sol│
   │  single owner,    │      │  emergency stop    │      │ keyed, fixed-  │
   │  two-step transfer│      │  state machine     │      │ window cap     │
   └─────────┬─────────┘      └─────────────────────┘      └────────────────┘
             │                ┌───────────────────┐
   ┌─────────▼─────────┐      │ ReentrancyGuard.sol│
   │ AccessControl.sol  │      │  per-contract       │
   │  many roles,        │◄────┤  reentrancy lock    │
   │  per-role admin     │     └───────────────────┘
   └─────────┬───────────┘
             │ underlies
   ┌─────────▼───────────────┐
   │ TimelockController.sol   │  delayed, cancellable,
   │  PROPOSER/EXECUTOR/       │  role-gated execution
   │  CANCELLER roles           │
   └───────────────────────────┘

   All of the above are inherited together by:
   ┌────────────────────┐
   │  ExampleVault.sol   │  concrete worked example
   └────────────────────┘
```

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) for the full module
inventory, the reasoning behind each module's scope, and composition
patterns beyond the shipped example.

Design principles behind every module in this repo:

- **Generic APIs** — modules expose behavior (`onlyOwner`, `onlyRole`,
  `whenNotPaused`, `nonReentrant`), never domain-specific assumptions.
  `ExampleVault` defines what `OPERATOR_ROLE` *means*; `AccessControl`
  has no opinion on that.
- **Minimal gas overhead** — no unnecessary storage reads/writes; custom
  errors instead of revert strings; no unused hooks or virtual dispatch
  beyond what inheritance requires.
- **Fail safe, not silent** — invalid configuration (e.g. zero-address
  owner, zero-length rate-limit window) reverts at the point of the
  mistake, not later.
- **Composability over inheritance depth** — modules are independent
  wherever possible (only `TimelockController` deliberately depends on
  `AccessControl`; see `docs/ARCHITECTURE.md`), so contracts can pick
  exactly the subset they need.
- **Defense in depth** — access control (who), pausability (when),
  reentrancy guards (how many times), and rate limiting (how much) are
  four independent layers, each still meaningful if another one fails.

## Folder Structure

```
solidity-security-toolkit/
├── src/
│   ├── access/
│   │   ├── Ownable.sol             # single-owner, two-step transfer
│   │   └── AccessControl.sol       # multi-role, per-role admin hierarchy
│   ├── utils/
│   │   ├── Pausable.sol            # emergency-stop state machine
│   │   ├── ReentrancyGuard.sol     # per-contract reentrancy lock
│   │   ├── RateLimiter.sol         # keyed, fixed-window throughput cap
│   │   └── TimelockController.sol  # delayed, role-gated execution
│   └── examples/
│       └── ExampleVault.sol        # worked example combining 4 modules
├── test/
│   ├── access/
│   │   ├── Ownable.t.sol
│   │   └── AccessControl.t.sol
│   ├── utils/
│   │   ├── Pausable.t.sol
│   │   ├── ReentrancyGuard.t.sol
│   │   ├── RateLimiter.t.sol
│   │   └── TimelockController.t.sol
│   ├── examples/
│   │   └── ExampleVault.t.sol      # unit tests, incl. role/owner "seam" checks
│   └── invariant/
│       ├── ExampleVaultHandler.t.sol    # bounded, curated action surface
│       └── ExampleVaultInvariant.t.sol  # solvency invariants
├── docs/
│   └── ARCHITECTURE.md             # module inventory & composition patterns
├── script/                         # deployment & operational scripts
├── .github/workflows/
│   ├── ci.yml                      # fmt, build, test, coverage, slither
│   └── release.yml                 # tag-triggered GitHub Releases
├── foundry.toml                    # compiler, fuzz, invariant, fmt config
├── remappings.txt
├── package.json                    # npm distribution metadata
├── .env.example
├── CONTRIBUTING.md
├── SECURITY.md
├── CHANGELOG.md
└── LICENSE
```

## Supported Tests

Foundry's full testing surface is used across the toolkit:

| Test type | Purpose | Status |
|---|---|---|
| Unit tests | Verify each function's happy path and revert conditions | Enabled: all 6 modules + `ExampleVault` |
| Fuzz tests | Verify properties hold across randomized inputs (addresses, amounts, timestamps) | Enabled: all 6 modules + `ExampleVault` |
| Invariant tests | Verify system-wide properties hold across arbitrary call sequences (e.g. "vault ETH balance always equals net deposits") | Enabled: `ExampleVault` (`test/invariant/`) |
| Fork tests | Verify behavior against real deployed state | Not yet needed — no module here integrates with external deployed contracts |
| Differential (`--ffi`) tests | Compare against a reference implementation for critical math | Not yet needed — no module here has math complex enough to warrant one; `forge test --ffi` still runs in CI so this is ready to adopt when needed |
| Static analysis (Slither) | Catch known vulnerability patterns automatically | Enabled in CI |

## Roadmap

- [x] **Phase 1** — Repository setup, folder structure, `Ownable`,
      `AccessControl`, `ExampleVault`.
- [x] **Phase 2** — Full unit + fuzz test suites for `Ownable` and
      `AccessControl`; `SECURITY.md`.
- [x] **Phase 3** — Handler-based invariant test harness for
      `ExampleVault`; `Pausable` and `ReentrancyGuard` modules, wired
      into `ExampleVault`.
- [x] **Phase 4** — Additional reusable modules: `RateLimiter` and
      `TimelockController`, each with unit + fuzz tests.
- [x] **Phase 5** — `package.json` for npm distribution, `CHANGELOG.md`,
      a tag-triggered release workflow (`.github/workflows/release.yml`),
      and expanded architecture documentation (`docs/ARCHITECTURE.md`).

**What's intentionally not included (candidates for a future phase):**
upgradeable-safe (`initializer`-based) variants of these modules for
proxy deployments; a true sliding-log or token-bucket rate limiter for
tighter throughput smoothing than the current fixed-window model; an
actual tagged `v0.1.0` GitHub release (the automation is in place in
`release.yml` — pushing the first tag is a repository-owner action
outside the scope of writing the code itself).

## Contribution Guide

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for development setup, the
required checks for every PR (`forge fmt`, `forge build`, `forge test`,
`forge test --ffi`, `forge coverage`, `slither .`), and NatSpec / style
expectations. See [`SECURITY.md`](./SECURITY.md) for how to privately
report a vulnerability in the toolkit itself.

## Example screenshots

_Coverage report and Slither output screenshots will be added here once
this repo is pushed to GitHub and CI has run against it — they depend on
real Actions run output, which doesn't exist until then._

## License

[MIT](./LICENSE)
