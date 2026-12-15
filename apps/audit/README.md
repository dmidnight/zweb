# Independent Rust verifier

Rust 1.96.0, pinned dependencies. Build from this directory with `cargo build --locked --release`. Copy the executable to a clean host. Supply the public key fingerprint and latest event digest from a separate trusted source.

```sh
./target/release/web5-audit export.json "$ROOT_FINGERPRINT" "$EXPECTED_HEAD"
```

The command validates the web5-local/1 ML-DSA-65 service chain, signer transitions, event order, IDs, realm, predecessor links, final snapshot commitment and export seal. Each journal key must have exactly the public fields `kty` (`AKP`), `alg` (`ML-DSA-65`) and `pub` (1,952 bytes). Signatures cover canonical JSON directly. Keys and 3,309-byte signatures use unpadded base64url.

Omitting the head disables freshness comparison. An old authentic prefix can pass in that mode. Input is limited to 64 MiB, 128 levels and JavaScript safe numeric range. A nonzero exit is a failed check. No private key or server is required. Witness signatures, actor assertions, historical authority, intermediate state transitions and external outcomes require separate checks.

## Differential checks

From this directory with the root Bun dependencies installed, run the following.

```sh
bun vectors.ts
sh verify.sh
bun compare.ts
```

The TypeScript generator uses ephemeral keys and writes only synthetic test inputs to ignored files under fixtures. The shell checks require rejection of snapshot corruption, checkpoint mismatch, incorrect keys, substitution of event signatures for seals, malformed signatures, untrusted rotation and signing a new seal with a retired key. Rust and Bun then evaluate identical ordered cases. The comparison covers projected action gates, reasons, outcomes, exact dependencies and emitted action events across three process families. Sibling workers run in both orders, with correction, time expiry and shared-controller variants.

`./target/release/web5-audit gates vectors.json` accepts an array of captured `{item, actor, now}` objects. Add `cmd` and `id` to evaluate a single case.act against its preceding state. This mode assumes already validated process/1 rules, assignments and case histories. It does not authenticate them or enforce cross-object links, delegation, migration or secondary policies. It is a differential test tool and must never authorize an external action.
