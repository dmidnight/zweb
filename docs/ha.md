# A09 synchronous failover exercise

Run `bun scripts/ha.ts` from a built checkout with Bun, Rust 1.96.0 and Docker. The launcher runs the [Rust integration drill](../backend/src/ha.rs). Run `bun scripts/recovery-pg-test.ts` separately to test encrypted backup, quarantine on a mismatched snapshot pin, safe restore into a fresh database, overwrite refusal and invalidation of sessions, pending requests and approvals. Allow about one minute after compilation. The program creates its own random Docker network, ephemeral PostgreSQL 17 containers, private encryption key and isolated signer and witness processes. The containers expose random loopback ports. The runner ignores wallet service, storage, PostgreSQL, model and payment configuration from the parent shell. Docker must support pause and tmpfs. Never repurpose the generated credentials or the single-host topology for production.

## What is measured

Two independent storage clients use the same encrypted journal. PostgreSQL requires a named synchronous standby and remote application of commits. Each measured update must include a pinned witness signature, link to the previous head and appear in the decrypted replica snapshot. The test confirms that the standby refuses writes. It uses test authorization inputs in the live journal layer and never dispatches a real side effect.

The test stops and restarts the custody and witness processes separately and injects an unavailable policy callback. Each failed request must leave the last published head unchanged. It then pauses the standby, waits for an observed PostgreSQL SyncRep wait and verifies that no acknowledgement escaped. Restoring the standby allows the pending update to finish.

The exercise fences the old primary by stopping its disposable container. During quarantine the harness inspects the read-only replica, verifies the current pinned head, checks the service signature and replays the journal. It rejects the stale encrypted backup against the separate witness. Only after these checks does it promote the standby, resolve pending journal writes and provision another synchronous replica. It verifies the first new witnessed command on that replacement. Timings include provisioning the replacement. An integrity failure aborts the exercise. The runner reports latency target misses separately from correctness assertions.

## Rust release profile observations

Both launchers run `cargo test --release`. This optimized local run retained all acknowledged writes and met the four-hour recovery target. The p95 uses nearest rank, so it is the slowest of the eleven successful commands in this small sample. An earlier debug build measured 1,648 ms during concurrent builds. Host load varied between runs.

| Observation | Measured result |
| --- | --- |
| Acknowledged events retained | 12 of 12 |
| Sampled command p95 including the interrupted update | 211 ms over 11 successful requests, below 750 ms |
| Observed application on standby and witness coverage within five seconds | 11 of 11 measured updates, maximum 239 ms |
| Observed synchronous block before resuming replication | 129 ms |
| Verified primary read recovery | 508 ms |
| First verified write after restoring redundancy | 1,174 ms |
| Signer, witness and policy failure injections | All three failed closed |
| Stale recovery candidate | Rejected |

The three injected service failures count against availability. The p95 above describes successful commands only. This short fault exercise does not establish the rolling [30-day objectives](operations.md#service-objectives-and-signals). The runner reports measured values and threshold comparisons as JSON. Results depend on hardware and host load.

## Deployment limits

This exercises primary loss on a single host with a controlled stop, a paused replication path and separate local custody processes. It does not exercise a total region loss, repeated automatic elections, independent geographic custodians, an off-site recorder or continuous log archiving. It does not provision a Kubernetes control plane or qualify the default Compose installation as highly available. Carry out [recovery](recovery.md) and [operational acceptance](operations.md) against each real deployment. A missing independent checkpoint, unresolved effect, uncertain fencing or absent retention ledger requires continued quarantine.
