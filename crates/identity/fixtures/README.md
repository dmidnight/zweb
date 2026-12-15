# Zweb solo cross-language vector

[solo.json](solo.json) contains one inception and one rotation produced by the [TypeScript SDK](../../../packages/identity/index.ts). Both events have pure ML-DSA-65 signatures. The test seeds are public. Never use them for real identities.

## Reproduction

Use 32 bytes of value 1 for the initial controller, 32 bytes of value 2 for the first successor and 32 bytes of value 3 for the following successor. Sign the exact UTF-8 event bodies. The outer bundle is transport metadata, so formatting the enclosing JSON does not affect verification.

The [Rust tests](../tests/kel.rs) reconstruct both events and compare their bytes, signatures and identifiers with the fixture. The final event digest is `IDZFRl3pCGWlB-nEsMdxeJdmQkH1ORVH2d1mJu_BiAwC`. The key selected by the resulting document has fragment `IB9YAzlF8xnD_yhniQ3PdsntMVxfvizAEgnjOlbZnGR8`.

From the repository root, run `cargo +1.96.0 test --locked --manifest-path crates/identity/Cargo.toml` and `bun test packages/identity/index.test.ts`. Both implementations share a Rust cryptographic library. These checks exercise the wire format and signing inputs. They cannot establish independent cryptographic assurance or network freshness.
