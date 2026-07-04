# Security Policy

## Why this file exists

A repo that publishes reusable access-control primitives is a natural
target: a vulnerability here doesn't just affect this repo, it potentially
affects every contract that inherits `Ownable` or `AccessControl`. This
policy exists so a finder knows exactly how to reach maintainers privately,
instead of defaulting to a public GitHub issue that tips off attackers
before affected downstream projects can react.

## Supported versions

| Version | Supported |
|---------|-----------|
| `main` (pre-release, Phase 1–2) | Yes, best-effort |

Versioned releases will be tracked here once the toolkit reaches the
"published as an installable package" milestone in the
[Roadmap](./README.md#roadmap).

## Reporting a vulnerability

**Do not open a public GitHub issue or pull request for a suspected
vulnerability.**

Instead:

1. Email the maintainers at `security@ayushmann79.example` (placeholder — update
   once a real contact exists) with:
   - A description of the vulnerability and its potential impact.
   - The affected file(s) and, if possible, a minimal reproduction
     (a Foundry test demonstrating the issue is ideal).
   - Whether you are aware of it being actively exploited anywhere.
2. You will receive an acknowledgment. We aim to provide an initial
   assessment and a rough timeline for a fix.
3. Please allow a reasonable disclosure window before publishing details
   publicly, so downstream projects have a chance to update.

## Scope

In scope:
- `src/access/Ownable.sol`
- `src/access/AccessControl.sol`
- Any other module added under `src/` in later phases
- The CI/testing infrastructure itself, if a gap in it could let a
  vulnerable change merge undetected

Out of scope:
- `src/examples/*` — these are illustrative, not intended for production
  deployment as-is. Issues there are still welcome via a normal public
  issue, since they carry no downstream-inheritance risk.
- Vulnerabilities that require a compromised/malicious admin or owner key
  to already be in the attacker's control (that is the threat model these
  modules explicitly place trust in, not a bug in the modules themselves).

## Recognition

Reporters who follow responsible disclosure will be credited (with
permission) in the release notes for the fix.
