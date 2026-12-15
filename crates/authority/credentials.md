# One-time hybrid age attestations

This file exchange tests a specific claim that an authenticated applicant is at least 18. The verifier learns the result without receiving a date of birth. The issuer and the independent status authority both see the verifier, the request time and a fresh holder public key. They can correlate the exchange. An applicant can also share a key. For a private zero-knowledge requirement the verifier refuses to start. The classical CL proof format is incompatible with this path.

Each authorization uses the paired Ed25519 and ML-DSA-65 keys. Issuance, positive status and presentation sign distinct statements bound to the same policy, verifier, operation and 120-second challenge. The verifier stores its pending requests in a locked journal. It atomically consumes a valid request before returning a new head. The journal contains no age evidence, presentation, holder key or birthday.

## Reproduce locally

Use a private Unix host and an encrypted scratch volume. These commands put the roles together only for a disposable interoperability check. Use the repository root in a Bash shell, with Rust 1.96.0 and the normal pinned dependency cache. Each command writes exact bytes. Do not reformat JSON or append a newline.

```bash
set -eu
umask 077
cargo +1.96.0 build --locked --manifest-path crates/authority/Cargo.toml \
  --bin zweb-authority --bin zweb-credential
export PATH="$PWD/crates/authority/target/debug:$PATH"
scratch=$(mktemp -d)
cd "$scratch"
zweb-authority keygen issuer.key > issuer.public
zweb-authority keygen status.key > status.public
zweb-authority quorum 1 issuer.public > issuer.quorum
zweb-authority quorum 1 status.public > status.quorum
zweb-credential policy local 1 active issuer.quorum status.quorum > policy
pin=$(zweb-credential pin policy)
head=$(zweb-credential init "$PWD/state" policy "$pin" age.example)
```

In a deployment, authenticate the policy fingerprint and audience independently. Keep the latest verifier head in trusted storage outside the journal and its backups. Issuer and status keys belong on separate hosts. The issuer must independently authenticate the applicant, check eligibility and bind that applicant to the holder enrollment. The status authority must establish current issuer and credential standing itself. The CLI prepares the exact statements for those decisions. It does not verify identity documents. Never sign a statement provided by an applicant directly.

Run this exchange within 120 seconds. Use fresh filenames for every request and holder key. Enrollment and presentation run on the holder. Only enrollment leaves the holder until the final presentation. The verifier uses its own saved request bound to its protected action.

```bash
head=$(zweb-credential request "$PWD/state" "$head" request)
zweb-credential enroll policy "$pin" age.example request holder.key > enrollment
zweb-credential issuance policy "$pin" enrollment > issue.intent
zweb-authority sign issuer.key issue.intent > issued
zweb-credential active-status policy "$pin" enrollment issued > status.intent
zweb-authority sign status.key status.intent > active
zweb-credential authorize issued active > authorization
zweb-credential present policy "$pin" age.example enrollment holder.key authorization > presentation
head=$(zweb-credential verify "$PWD/state" "$head" request presentation)
if zweb-credential verify "$PWD/state" "$head" request presentation; then
  exit 1
fi
```

The final rejection is expected. Only a successful verify with a complete new head permits recording the decision. Every state command returns the new head as 96 lowercase hexadecimal characters. Save it independently before using the result. On interrupted output or failed persistence, stop and reconcile the verifier state. Treat an uncertain action as unresolved. The verifier cannot provide an atomic transaction with a separate business database or detect rollback of the external head itself. A host clock must remain trustworthy. A successful presentation removes the temporary holder key file. Snapshots can retain copies, and failed or abandoned attempts may leave the file behind. Retire the disposable directory and its secrets after the check.

## Emergency suspension, key replacement and reissuance

The current status quorum can suspend an issuer without its cooperation. Applying a change clears pending requests. Until a suspension arrives, a signed status can remain usable for the original 120-second lifetime. A new enrollment needs a new status decision. Review both policies and the transition before signing. Use a fresh transition if the 120-second approval window closes.

```bash
zweb-credential policy local 2 suspended issuer.quorum status.quorum > suspended
zweb-credential transition policy suspended > stop.intent
zweb-authority sign status.key stop.intent > stop.proof
head=$(zweb-credential suspend "$PWD/state" "$head" suspended stop.intent stop.proof)

zweb-authority keygen replacement.key > replacement.public
zweb-authority quorum 1 replacement.public > replacement.quorum
zweb-credential policy local 3 active replacement.quorum status.quorum > next
zweb-credential transition suspended next > change.intent
zweb-authority sign issuer.key change.intent > old.approval
zweb-authority sign replacement.key change.intent > new.approval
zweb-authority sign status.key change.intent > status.approval
zweb-credential authorize old.approval status.approval > prior
zweb-credential authorize new.approval status.approval > successor
head=$(zweb-credential rotate "$PWD/state" "$head" next change.intent prior successor)
```

For reissuance distribute and authenticate the new policy and pin, then repeat the exchange with `next`, its pin, `replacement.key` and fresh request and holder key paths. Reinstatement needs both prior and successor approvals. Losing the prior quorum requires a separately trusted new enrollment. A multi-member role can combine distinct proofs for a single statement with `zweb-credential proofs PROOF...`. Verify every signer uses the same bytes.

Run `cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --bin zweb-credential` from the repository root for restart, concurrent replay, expiry, suspension, rotation and reissuance checks.
