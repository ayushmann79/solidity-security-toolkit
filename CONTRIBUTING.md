# Contributing

Thanks for considering a contribution to the Solidity Security Toolkit. This
project's value comes from being trustworthy reusable tooling, so the bar for
merging is deliberately high on correctness and clarity, not on cleverness.

## Before you start

- **Open an issue first** for anything beyond a small fix (new module, new
  check, breaking API change) so the design can be discussed before code is
  written.
- Check the [Roadmap](./README.md#roadmap) to avoid duplicating work already
  planned for a specific phase.

## Development setup

```bash
git clone https://github.com/ayushmann79/solidity-security-toolkit.git
cd solidity-security-toolkit
forge install
forge build
forge test
```

## Requirements for every pull request

1. **`forge fmt`** — run it before committing; CI checks formatting and will
   fail on unformatted code.
2. **`forge build`** — must compile with zero warnings.
3. **`forge test`** and **`forge test --ffi`** — all existing tests must
   pass; new functionality must ship with new tests (unit tests at minimum;
   fuzz/invariant tests where the added surface has non-trivial state).
4. **`forge coverage`** — new code should not meaningfully reduce overall
   coverage. Untested branches (especially revert paths) are a common source
   of hidden bugs.
5. **`slither .`** — resolve or explicitly justify (in the PR description)
   any new finding above informational severity.
6. **NatSpec on every new public/external function, error, and event** —
   see existing modules (`src/access/Ownable.sol`,
   `src/access/AccessControl.sol`) for the expected style: a `@notice` for
   users, `@dev` for implementers, and a rationale comment block on the
   contract itself explaining *why* it exists and *why* it's designed the
   way it is, not just what it does.
7. **Follow the [Solidity Style Guide](https://docs.soliditylang.org/en/latest/style-guide.html)**
   for ordering (state vars → events → errors → modifiers → constructor →
   functions) and naming.
8. **Custom errors, not `require` strings** — consistent with the rest of
   the codebase, and cheaper on gas.

## Commit / PR conventions

- Keep PRs scoped to a single module or concern; a PR that mixes an
  unrelated refactor with a new feature is harder to review and to revert.
- Reference the roadmap phase or issue number in the PR description.
- Describe the *security* reasoning for any change to an access-control
  code path (who could previously do X, who can now, and why that's an
  improvement) — not just the diff.

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability in this
toolkit itself. See [`SECURITY.md`](./SECURITY.md) (added in a later phase)
for a private disclosure process once one exists; until then, contact the
maintainers directly.
