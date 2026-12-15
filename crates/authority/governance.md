# Hybrid governance archive

`zweb.governance/1` is an experimental finite-state process profile. It covers formation, process steps, adoption of a successor constitution, changes of controller and witness, and replay from genesis. It has its own signed history. It cannot infer authority from a pilot journal or convert old signatures to hybrid signatures.

## Verify an archive

Obtain both lowercase SHA-384 pins independently. Keep the genesis pin from formation and the latest witnessed head from a source outside the restored database. Supplying both pins from the archive defeats the check.

```sh
cargo +1.96.0 run --locked --manifest-path crates/authority/Cargo.toml \
  --bin zweb-governance -- decisions.jsonl "$GENESIS_PIN" "$HEAD_PIN"
```

The command prints the verified checkpoint and exits successfully only after replaying the complete history to that exact head. The result establishes historical validity under the pinned rules. A stale trusted pin cannot establish freshness. The command performs no signing and needs no network access once built.

Use `cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --lib governance::` for a self-contained local exercise. It moves a pending case to a new rule table requiring evidence, changes both sets of keys, replays the old evidence-optional step, checks the stricter new rule, and restores the ledger. Negative cases include a conflicting witness request after restart, a missing handoff proof, a duplicated voter, a truncated history, reused key material and an unsupported evaluator.

## Issue and retain a decision

1. The issuing application archives the [typed Genesis](src/governance.rs) and verifies its digest using `Ledger::start`. The constitution commits to the ordered rules, evaluator identifier, authority epoch, controller quorum and separate witness quorum. Each member uses an Ed25519 and ML-DSA-65 pair. Both parts are required. Each quorum has up to eight members. Witnesses must have a strict majority threshold. No public-key component can occur in both roles or be reinstated after removal.
2. Call `Ledger::propose` with an empty-object intent body, organization as audience, network, current authority epoch, fresh operation and challenge, validity window and command. Provide trusted UTC seconds for live checks. The proposal binds the preceding checkpoint, historical evaluator, complete command and computed result. The first decision must be `governance.form`. Subsequent decisions use `governance.advance` or `governance.adopt`.
3. The **preceding** controller quorum signs the proposal using the authority crate's `sign`. For adoption, the successor quorum additionally signs `Ledger::acceptance` with purpose `governance.accept`. That approval cannot authorize the old side. Collect the exact signature arrays in a `Decision`. Preserve their order on retry.
4. Each independently operated witness checks this decision against its own ledger and calls `Ledger::witness`. The signer commits the decision digest at the previous head in a private journal before releasing its countersignature. The journal permits only an exact retry at that head. The current quorum signs `governance.witness`. Adoption also requires incoming witnesses to sign `governance.assume`, even when membership stays the same.
5. Call `Ledger::apply` on the resulting `Record` with the current time. Persist the record and updated head atomically before acknowledging the decision. Verify and retain that head independently. A head commits to the proposal and recursively to every preceding checkpoint. Equivalent valid signature subsets share the same semantic head. Replay still verifies both complete quorum certificates for every adoption.
6. After recovery, fence the previous writer, reconcile with the independently retained latest head, recover the witness journals separately and use `restore` to rebuild the ledger. This recovers the operation, challenge and retired-key history. Witness journals need protected storage with exclusive creation, directory synchronization and rollback protection. Keep a conflicted or incomplete reservation frozen for operator investigation. Deleting it to unblock a retry can permit a fork.

## Versioning and limits

Archive each value with the authority crate's `canonical` encoder. Store one genesis followed by one record per line with a final LF on every line. The reader limits each object to 1 MiB and a full audit to 64 MiB. Proposals are limited to 512 KiB to reserve room for the signatures. An oversized history cannot be truncated to pass. This profile has no segmented restore.

The evaluator and transform identifiers pin the semantics compiled into this verifier. The process definition consists entirely of the signed table of up to 128 deterministic rules. There are no downloadable dependencies or custom scripts. Each case starts at `start` and ends irrevocably at `closed`. All stages must be reachable and have a path to completion. `zweb.workflow/1` permits a null evidence field. `zweb.workflow/2` requires a lowercase SHA-384 evidence commitment for every step. Neither interprets the underlying facts. A version 2 constitution cannot revert to version 1.

Adoption advances the epoch by one. The only migration is `zweb.governance.carry/1`. The signed command includes the complete successor and the exact target stage for every open case. Closed cases stay closed. No silent reset, closure, omission or unsigned exception is allowed. The signed previous and resulting state roots bind the migration. Unknown evaluators or transformations stop replay.

This profile assumes trustworthy onboarding of distinct people, protected keys, honest intersecting witnesses, a trusted clock and independent retention of checkpoints. A quorum of distinct keys cannot prove distinct operators. Another application must supply its own integration for the full organizational ballot, office and process semantics. A successful archive check confers no authority to replace those semantics.
