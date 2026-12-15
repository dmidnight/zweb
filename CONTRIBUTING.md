# Contributing to Zweb

Start with the [reviewer walkthrough](docs/zcash-review.md) for shielded payments or the [architecture](docs/architecture.md) for the full system. Describe the user problem, the trust boundary and how a second person can reproduce it. Use [private reporting](SECURITY.md) for sensitive findings.

## Before changing behavior

- Compare the existing tests, wire examples and decision record. For money, document the result of a retry before and after the external effect. Include loss of a response, conflicting requests, revocation and restart.
- For protocol changes follow the [evolution rules](docs/evolution.md). Explain how a verifier treats unknown versions, old receipts and incompatible state. Never regenerate historical signatures to make a test pass.
- Follow existing Rust conventions and the [librustzcash contribution style guides](https://github.com/zcash/librustzcash/blob/main/CONTRIBUTING.md#styleguides). Use locked dependencies, bounded inputs and explicit errors. Keep crypto in Rust. Use Bun and strict TypeScript for clients and scripts.
- Contributions must be yours to share under the [MIT license](LICENSE). Identify other authors, licenses and relevant upstream revisions. Keep third-party notices intact. Do not include credentials, user records, wallet exports, private configuration, real payment evidence or generated build directories.

## Check a change

Use Bun 1.4.5 and Rust 1.96.0 on macOS or Linux. Install dependencies with `bun install --frozen-lockfile`. Run `bun run build`, `bun run typecheck`, `bun run test` and the affected locked Cargo tests. Review any changes to the runtime fingerprint before committing. Exercise browser changes with a disposable wallet. From a clean commit, run `bun run review:zcash` for payment changes and follow [release operations](docs/release-operations.md) for full qualification.

A pull request should identify the tested commit, assumptions, affected protocols, negative cases, results, known limitations and responsible human reviewer. Distinguish test fixtures from live infrastructure. Explain material AI assistance and how the changes were checked. Keep submissions focused. Use synthetic inputs, never real funds, in automated tests.
