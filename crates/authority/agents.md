# Encrypted factory handoffs

`zweb-agent` accepts one result for one fenced attempt. It verifies a controller quorum, the exact worker, an independently pinned receiver certificate and a live wallet grant. It commits revocation or acceptance with the updated wallet. Accepting an artifact never authorizes deployment, payment, publication or a grant to another worker.

This candidate is a Unix file adapter for an authenticated wallet host. **Use the wallet host's own trusted state.** The command cannot issue a passkey session, infer user verification from a file or authenticate a checkpoint supplied by the broker.

## Build and check

```sh
cargo +1.96.0 build --locked --release --manifest-path crates/authority/Cargo.toml --bins
cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --lib agents::
cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --bin zweb-agent
export PATH="$PWD/crates/authority/target/release:$PATH"
```

The CLI tests exercise the command parser and file operations, racing two deliveries and recovering from committed storage after loss of the original request. They use isolated test keys and a signed test-host attestation. Physical WebAuthn and independent custody require deployment evidence.

## Provision one attempt

Use `umask 077` in a trusted directory on an encrypted local filesystem. Use separate machines for the controller, worker and receiver. Key files contain unencrypted secrets. Follow the [identity ceremony](operator.md) and [recipient certification](storage.md). The receiver keeps the 64-byte ML-KEM-768 seed private and certifies the corresponding public key for the job's network and epoch. The worker signs with a separate 32-byte ML-DSA-65 seed. A storage context with `purpose` set to `storage.record` suffices for certification. The handoff itself uses `agents.handoff`.

Protocol JSON uses sorted keys, safe integers and no whitespace or trailing newline. For a canonical document, `zweb-agent digest FILE` emits the SHA-384 digest as a JSON string of 96 lowercase hex characters. Use separate keys for each role.

Construct `policy.json` from the authoritative assignment, with exactly the [Policy fields](src/agents.rs).

- `network`, `epoch`, `controller_checkpoint` and `issuer` identify the independently resolved current authority. Use the digest of the checkpoint object and the complete current quorum.
- `audience`, `realm`, `case_id`, `revision`, `fence` and `stage` select a single attempt. Stage is `implement`, `test` or `review`. Revision and fence must be positive.
- `source`, `inputs` and `runtime` are separate digest pins for the approved source, input set and runtime manifests. Verify the execution environment separately.
- `worker` and `receiver` are complete ML-DSA-65 public key strings. `recipient_certificate` is the digest of the receiver's authenticated certificate. `max_bytes` limits the result to at most 8 MiB.

The host reserves the operation and challenge uniquely. The grant lasts at most ten minutes. Each controller inspects the entire intent on its own trusted display before signing. For a threshold grant, pass each controller proof file to `issue`.

```sh
zweb-agent ticket > grant-ticket.json
zweb-agent propose policy.json grant-ticket.json > request.json
zweb-authority sign controller.key request.json > controller.proof
zweb-agent issue policy.json grant-ticket.json controller.proof > grant.json
zweb-agent id grant.json > grant-id.json
zweb-agent ticket grant.json > action.json
```

The wallet host independently checks that the grant ID is the digest of the approved request. Use [Wallet::apply](src/wallet.rs) with `Command::Grant`, the active session, this ID and an expiration within both the session and grant. Verify real origin-bound WebAuthn user verification, controller and device proofs for the exact intent. Serialize the resulting wallet with `Wallet::snapshot()` and retain `Wallet::pin()` independently. Keep snapshots private, with mode 0600.

## Deliver or revoke

Give the worker an independently authenticated grant ID, the grant, the verifier's fresh action ticket and the receiver certificate. Only the worker holds its signing key. Send the resulting handoff to the recipient.

```sh
zweb-agent seal grant.json grant-id.json action.json receiver.cert worker.key artifact.bin handoff.json
```

The host holds two separate 0700 directories. Reserve `pins` for authoritative checkpoints and `records` for recoverable encrypted handoffs, signed evidence and wallet snapshots. Before the decision, the host writes canonical `pins/current.json` with mode 0600. All fields below are required.

| Field | Trusted source |
| --- | --- |
| `profile` | Literal `zweb.agent-pins/1` |
| `identity` | Current witnessed checkpoint object, including DID, epoch and head |
| `wallet` | Independently retained wallet pin after grant registration |
| `grant` | Approved grant ID |
| `action` | Verifier-issued ticket object from `action.json` |
| `artifact` | Private pin from `zweb-agent artifact INDEPENDENT_BUILD`, or null for revocation |

Keep the artifact pin local. Derive it from independently verified bytes. A worker-supplied digest cannot establish reproduction. Check the current lease, job fence, session, policy, device state and identity immediately before the decision. Freeze other wallet writes until the host imports the committed transition. Use the same exclusive directory lock as the adapter when updating host checkpoints.

```sh
zweb-agent receive pins records history.json wallet.json grant.json receiver.cert receiver.seed handoff.json
```

To revoke before acceptance, have the controllers inspect and sign the revocation intent. The first successful terminal decision consumes the wallet grant.

```sh
zweb-agent revoke-intent grant.json action.json > revoke.json
zweb-authority sign controller.key revoke.json > revoke.proof
zweb-agent revoke pins records history.json wallet.json grant.json revoke.proof
```

## Restart and recovery

The adapter locks the private checkpoint directory, verifies the live state, writes and syncs an immutable record, then atomically creates `pins/<prior-wallet-pin>.commit` without overwrite. That marker binds the prior checkpoint, record, terminal assignment and updated wallet pin. A record without its marker confers no authority. Preserve the original checkpoint, marker and record together for recovery, protecting the checkpoint and marker separately from record rollback.

After a lost response, look for the marker. If present, recover the terminal state. If absent, first verify that the checkpoint storage is intact and authoritative before retrying. Never clear a marker to unblock a retry. Export the committed wallet after either decision. Only an accepted result can release plaintext, and only to the original recipient. These commands create fresh output files and print the commit metadata.

```sh
zweb-agent wallet pins records next-wallet.json
zweb-agent recover pins records receiver.cert receiver.seed recovered-artifact.bin
```

Import the returned wallet under the new pin before allowing further operations. Archive the pending checkpoint as part of the decision before advancing to another job. Recovery reads an existing result. It never advances case state or reissues a grant. Missing or corrupt committed evidence blocks recovery.

This is a single-writer local journal. A rollback or fork of the trusted host's entire checkpoint history defeats its replay defense. A multi-host deployment needs coordinated fencing. Wallet snapshots, assignment metadata, worker identifiers, ciphertext lengths and timestamps are sensitive. Static receiver key compromise can expose past handoffs. Revocation cannot retract copies a recipient already obtained.
