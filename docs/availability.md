# High-availability measurements

Run `bun scripts/availability.ts .local/telemetry/availability.json` on the private collector host. With no file argument the evaluator reports **unknown** and freezes the release decision. Never replace absent traffic with a test or a healthy readiness probe.

The script checks the numerical [operating objectives](operations.md#service-objectives-and-signals). A reviewer must authenticate the export, verify that the deployment and image digests match the candidate and audit recovery receipts separately. The source digest binds the report to the exact bytes reviewed. The application HTTP histogram counts unrelated requests and misses failures before the API. It cannot supply this export by itself.

## Private collector export

Use JSON with exactly the following fields. All instants are UTC ISO 8601 strings with three fractional digits and a trailing Z. All digests are `sha256:` followed by 64 lowercase hexadecimal digits. Keep raw events and supporting signed records separately. Exclude user identifiers, request bodies, record IDs and keys.

| Field | Meaning |
| --- | --- |
| profile | `zweb.availability/1` |
| deployment | Digest of the signed deployment manifest |
| image | Deployed image digest |
| end | Exclusive minute boundary for the latest 30 days, at least five minutes old to allow witness completion. Evidence older than 65 minutes is partial. |
| minutes | Ordered list of 43,200 one-minute deltas for this deployment and image. Mark gaps by omitting the row. Include observed zero-traffic minutes. |
| recoveries | All recovery drills and actual incidents for this deployment over the past 90 days, including failed attempts |

Each minute has an `at` inclusive timestamp and these nonnegative integer fields. Classify requests at ingress and events at commit. Join correlated receipts inside the private collector before counting. Count each event once. A missed deadline stays missed even if the operation succeeds later. When the collection pipeline loses coverage, omit the affected minute rather than estimating the counts.

| Field | Source |
| --- | --- |
| commands | All valid authenticated command requests including dependency failures, timeouts and maintenance |
| definitive5s | Commands with definitive responses within five seconds including correct policy refusals |
| under750ms | Commands with definitive command latency strictly below 750 ms excluding artifact transfers and asynchronous execution |
| committed | All events committed during the minute |
| projected5s | Events observed by all required read models within five seconds |
| witnessed5m | Events with verified witness coverage within five minutes |
| both | Events individually meeting **both** deadlines |

Each recovery contains `at` (assessment time), `scope` (`zone` or `site`), `evidence` (digest of retained recovery report), `fenced` and `verified` (booleans), plus nonnegative integer counts `lostAcknowledged`, `lostProtected`, `ordinaryLossMs` and `restoreMs`. Measure losses against the newest consistent verified point. A failed or incomplete recovery must carry `verified=false`. Both scopes require recent evidence. The 90-day cutoff is a conservative interpretation of quarterly drills.

## Decision

The evaluator checks the 99.9% request target, nearest-rank p95 latency and joint 99% event deadline across the whole window. It reports the peak failures across sliding 60-minute intervals. `page=true` means at least one such interval consumed 10% of the budget. Configure live paging separately. A zero remaining whole-request budget freezes releases even if the ratio still meets the objective. A passing result alone cannot establish administrative independence, actual fencing, clock integrity, capacity under failover or production readiness.

| Exit | Meaning |
| --- | --- |
| 0 | Passed measured thresholds, budget remaining |
| 1 | Failed measured thresholds or exhausted budget |
| 2 | Unknown or partial, including stale data, missing minutes, no command or event traffic, or absent recent recovery tests |
| 3 | Invalid input or read failure |

Run `bun test scripts/availability.test.ts` for boundary cases. The tests construct disposable data only.

## Collect a real window

Configure the Rust wallet service on each writer with `ZWEB_COMMIT_STREAM` set to an absolute append-only NDJSON destination inside a private writable directory. Give each writer its own file, owned by the service account with mode 0600. Set `ZWEB_DEPLOYMENT_DIGEST` to the digest of the signed deployment manifest and `ZWEB_IMAGE_DIGEST` to the verified installed image digest. Start fresh files for every change of either digest. Do not mount the evidence directory into other tenants. Schedule private archival, rotation and disk monitoring.

The journal emits a redacted receipt after a successful publication. Idempotent retries do not emit another receipt. The receipt contains kind `commit`, both digests, the publication time in Unix milliseconds, a deployment-scoped hash of the event head, projectedMs and witnessedMs. The local read model commits atomically and the configured witness receipt is verified before publication, so these two elapsed times are zero. Absent witness coverage is null. Deployments requiring additional projections must join those receipts privately by event hash and replace projectedMs with the slowest required elapsed time, or null for missing coverage. Reconcile the publication timestamps against database commit times, including boundary events. A write failure after database commit logs a warning. Any lost receipts must leave a gap.

On an independent collector, assemble a private inventory JSON with exactly these fields.

- `deployment` and `image` are the two authenticated digests above.
- `coverage` contains observed minute objects with `at` (Unix milliseconds at minute start), `commands`, `definitive5s`, `under750ms` from authenticated ingress and `expectedCommits` from the independent journal audit. Include only complete minutes in the latest 30-day interval ending at the UTC minute five minutes before invocation. Leave out any minute for which coverage is uncertain. Audit the actual event ID sets as well as counts. A crash between commit and receipt emission can lose a record.
- `recoveries` contains the full incident and drill inventory described above, including failures.

Concatenate complete lines from all writers for the matching deployment and image. The temporary SQLite replay index requires free space proportional to unique event count. Place TMPDIR on protected storage. Run the following with a new output filename for each export.

```sh
bun scripts/collect-availability.ts inventory.json commits.ndjson availability.json
bun scripts/availability.ts availability.json
```

The collector rejects duplicate events, mixed deployments and extra fields. It omits minutes where the independent expected count differs. Partial exports are written for diagnosis and exit nonzero. Only aggregate evidence belongs in the review packet. The collector cannot authenticate upstream inventory or reconstruct requests that never reached the service. Keep original edge records and signed journal audits available to reviewers.

For Compose add `-f compose.telemetry.yaml` to the existing stack with `--no-build`. Set ZWEB_TELEMETRY_DIR to a fresh absolute directory owned by UID 1000 with mode 0700. Set both digests above after verifying the signature and installation. Keep the writer mount private. Do not mix pilot records with qualification fixtures. The export alone grants no approval.

Begin the controlled observation window with the signed candidate. Collect reviews near the end of the window so that they stay valid. Recheck funded settlement within 24 hours of the final decision. Obtain operations approval last and refresh its evidence before the hourly freshness limit.
