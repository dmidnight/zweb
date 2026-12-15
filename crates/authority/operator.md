# Offline hybrid identity ceremony

The experimental command creates a separate `did:zwebpq` identity and a signed history file. It does not publish an identity, reassign a pilot account or transfer an office. Each signing key consists of an Ed25519 seed and an ML-DSA-65 seed. A quorum counts distinct hybrid keys.

Build the executable and run the end-to-end process checks from the repository root.

```sh
cargo +1.96.0 build --locked --release --manifest-path crates/authority/Cargo.toml --bin zweb-authority
cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --test operator
export PATH="$PWD/crates/authority/target/release:$PATH"
```

## Key custody

Run key operations on Unix in a private directory outside the checkout. Use encrypted storage. The key file itself contains **64 unencrypted bytes**. The program creates it once with mode 0600, syncs it and the parent directory, and prints the public key as a single canonical JSON string. It rejects symlinks, additional hard links and inappropriate permissions when reading the key. Protect the host, its backups and the directory tree independently. The command uses a software signer and cannot enforce physical separation or prevent copying.

Each custodian runs their own command on their own machine, replacing the example filename with their role. Exchange public files using an authenticated channel. A separate current controller, successor, three recovery holders and four witnesses give nine keys for the example. The successor keeps its signing key offline until rotation.

```sh
umask 077
zweb-authority keygen current.key > current.pub
zweb-authority public current.key > current-check.pub
cmp current.pub current-check.pub
```

## Establish the policy

On the coordinating machine, use the authenticated public files. A holder who already knows the correct successor commitment should compare the proposal to that commitment. Replacing it with an unverified value could prevent future rotation.

```sh
zweb-authority quorum 1 current.pub > current.json
zweb-authority quorum 1 successor.pub > successor.json
zweb-authority quorum 2 r1.pub r2.pub r3.pub > recovery.json
zweb-authority quorum 3 w1.pub w2.pub w3.pub w4.pub > witnesses.json
zweb-authority incept test current.json successor.json recovery.json witnesses.json > intent.json
zweb-authority checkpoint intent.json > proposal.json
```

The word `test` is the chosen network label. Use the same network throughout. The proposed checkpoint names the DID, epoch and expected head for signers to compare independently. It proves no authorization by itself. The history discloses the current, recovery and witness public keys and commits to the successor quorum. Keep the complete successor quorum file available for the opening.

Inspect the exact intent on a trusted display, including all identities, the policy, operation, challenge, audience, network, epoch and validity interval. Preserve the canonical bytes. Files have no final newline. The clock uses Unix seconds. New identity proposals have a ten-minute window, so coordinate holders in advance. Generic signing checks the intent grammar and time window. The person signing must validate the meaning and provenance of other applications' intents.

## Authorize and witness

After each holder has independently checked the same intent, the current controller and two recovery holders issue individual proofs on their separate machines.

```sh
zweb-authority sign current.key intent.json > current.proof
zweb-authority sign r1.key intent.json > r1.proof
zweb-authority sign r2.key intent.json > r2.proof
```

The coordinator can check an individual quorum before assembling the candidate. Generic verification checks signatures against the exact supplied intent and quorum. The caller must supply those trusted values and enforce operation and challenge uniqueness when accepting an action.

```sh
zweb-authority verify recovery.json intent.json r1.proof r2.proof
zweb-authority candidate - intent.json current.proof r1.proof r2.proof > candidate.json
```

Each witness compares the DID against the proposal agreed by the participants. In the commands below, `DID` and `HEAD` are shell variables containing the agreed DID and expected head. Each witness maintains its own durable journal. Create the directory once, then reuse it for that witness across all transitions. Never roll it back with the wallet or let the same witness key sign from multiple journal copies.

```sh
mkdir -m 700 journal
zweb-authority witness w1.key journal test "$DID" candidate.json > w1.proof
```

Collect signatures from at least three witnesses. The coordinator combines them and independently checks the signed history against the agreed checkpoint.

```sh
zweb-authority finalize test "$DID" - candidate.json w1.proof w2.proof w3.proof > history.json
zweb-authority history test "$DID" "$HEAD" history.json > resolved.json
```

Retain the verified history, the current pinned head and recovery instructions in separate failure domains. A historical replay checks the exact supplied tip. A stale trusted pin cannot reveal that a peer withheld a newer history. A witness may already have durably recorded a proposal even when delivery fails. Reuse the same candidate within its validity window. Conflicting proposals at the same epoch are refused. If that window closes without enough responses, preserve the records and investigate before attempting another transition.

## Rotate, recover or retire

Set `HEAD` to the externally trusted **prior** head. Prepare new public quorum files before starting. For an ordinary rotation, the next controller opens the prior successor commitment. Keep the recovery quorum unchanged. Supply a distinct future successor commitment.

```sh
zweb-authority rotate test "$DID" "$HEAD" history.json successor.json future.json recovery.json witnesses.json > change.json
zweb-authority checkpoint change.json > proposed-change.json
zweb-authority sign current.key change.json "$DID" "$HEAD" history.json > old.proof
zweb-authority sign successor.key change.json "$DID" "$HEAD" history.json > next.proof
zweb-authority candidate history.json change.json old.proof next.proof > candidate.json
```

Repeat the witness step on that candidate using each witness's existing journal. A witness policy change requires the old and new witness quorums. Compare the proposed new head independently, then verify before replacing any stored state.

```sh
zweb-authority finalize test "$DID" "$HEAD" candidate.json w1.proof w2.proof w3.proof > updated.json
zweb-authority history test "$DID" "$NEW_HEAD" updated.json > resolved-new.json
```

After loss, use `recover` with the same arguments as `rotate`, substituting a fresh replacement controller and successor quorum. Collect prior recovery approvals and the replacement controller quorum. Changing recovery holders also requires the incoming recovery quorum. For permanent retirement, use `retire NETWORK DID HEAD HISTORY` and collect the prior current and recovery quorums. Both operations require witnessing. A retired history resolves with a null policy. Applications must atomically advance their own checkpoints and revoke stale sessions, capabilities and grants. This offline command has no access to those services.
