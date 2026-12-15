# Operating a realm

A realm serves one organization. The operator owns availability and the records custodian owns retention and recovery. Each deployment declares its operators, trust roots, [capabilities and assurance](profiles.md), allowed network destinations, data residency, retention policy, recovery objectives and dependencies in a signed deployment manifest. Reject startup if realm identities disagree across stores, keys or configuration.

## Deployment profiles

These are reference deployment combinations. Choose capabilities independently subject to declared dependencies. A profile requirement cannot silently disappear when a service fails.

| Example | Topology | Operating boundary |
| --- | --- | --- |
| Local core | One laptop with local storage, enrolled keys, evaluator and console. Workers optional. | Run without network access. Export encrypted backups off device. Label local-only history, shared failure domains and any unrecoverable duties. |
| Independent-verification | Separately administered witness and off-site durable recorder. Neither needs a public network. | Require complete [authority coverage](protocol.md#proving-authority-at-a-decision) and protected finality for consequential operations. A witness retaining only a digest cannot restore a lost event. |
| Replicated | Three independently administered encrypted object copies, two required at admission. | Exercise restore from a surviving copy and repair under the retention policy. Object durability alone confers no proof of authority. |
| High-availability | Includes independent-verification and replicated. Kubernetes across three failure domains, at least two API replicas, one fenced PostgreSQL writer with synchronous standby and separate worker pools by clearance. | Distinct workload identities, namespaces, database credentials, encryption keys and backup locations per realm. Keep administrative interfaces private. |
| Disconnected | Local registry, clock, identities, policy bundles, signer and storage. Provide independent facilities inside the boundary when required. | Deny Internet egress. Admit signed, scanned bundles through a controlled transfer station. Track receipt IDs and reject replay. Expired trust material blocks affected actions. |
| Federation | Authenticated [exchange](federation.md) between separately administered realms. | HTTPS suffices. Require a second transport only for the enbox profile. |

Two sites must never independently advance the same authoritative stream. A disconnected client can save a draft and collect evidence. On reconnection it submits a command against the observed version for fresh authorization. An autonomous site needs its own realm and exchanges signed assertions.

## Recovery barrier

All installations record local commitment separately from durability, witness coverage and provider completion. Never release effects until their required guarantees are satisfied. A core-only realm reports its single-site risk. It cannot claim survival of losing that site.

In independent-verification and high-availability, protect at least constitutional and leadership changes, grants and revocations, holds and erasures, spending commitments and irreversible dispatch attempts. Before returning protected success or using newly granted powers, require a signed receipt from a separate failure domain confirming durable storage of the entire committed prefix through the group, including replay facts, idempotency records, authority epochs, outstanding obligations and recoverable dependencies. The recorder rejects forks and binds the realm, recovery generation, group ID, ordering commitment and covered position. Replicate incrementally. Never assume a later unprotected group can authorize an effect that depends on a pending group.

Apply restrictions immediately at local commit. While the recorder is unavailable, deny any gain of power or release dependent on the uncertain interval. Report pending protection and alert the responsible operator. Record a protective stop locally even during an outage. Require the same coverage for the release attempt itself before contacting a consequential provider. Reconcile recorded attempts with no terminal receipt, including those whose network send may never have occurred.

## Failure handling

The API acknowledges acceptance only after committing the event, command result and outbox entries together. Verify required encrypted objects are durably stored before referencing them. Collect unreferenced uploads after checking outstanding reservations and retention holds.

| Condition | Required behavior |
| --- | --- |
| Database leader unavailable | Fence the old writer before promotion. Reject mutations until leadership is proven. Clients retry with the original idempotency key. |
| Signer, policy or required identity check unavailable | Stop affected commands and external dispatch. Serve reads only with valid authorization and display the last verified revision. Complete missing receipt signatures from committed groups on recovery. |
| Clock, contact channel or identity service impaired | Log infrastructure health, last trusted time, uncertainty and delivery evidence. Do not treat an outage as human silence. Pause affected notice windows and resume only under the applicable continuity rule. Never extend a grant or acting term. If validity cannot be proven across the uncertainty interval, block use. |
| Projection behind | Report its coverage. Rebuild from events. Never authorize a change using stale prerequisites. |
| Worker lost during an external call | Expire the lease and reject late completion from the old holder. Reconcile the provider receipt before retry. Route ambiguous outcomes to human review. |
| Witness unavailable | Queue checkpoints durably. Display unwitnessed coverage and hold operations requiring independent confirmation. On conflicting receipts freeze writes and preserve both histories for investigation. |

Dispatchers bound retries with backoff and jitter. Quarantine exhausted jobs with the original delivery identity. An authorized redrive records the operator and reason, checks current authority and reuses that identity. A realm emergency stop suspends new external effects including retries. It cannot retract dispatched calls.

## Service objectives and signals

These are acceptance targets for high-availability, measured over a rolling 30 days. Core installations publish their own objectives and retain the same safety checks.

- At least 99.9% of valid authenticated command requests receive a definitive response within five seconds. Count dependency failures, timeouts and planned maintenance against the 0.1% request budget. A correct policy refusal counts as a response.
- The 95th percentile command latency is below 750 ms excluding artifact transfer and asynchronous execution. At least 99% of committed events reach required read models within five seconds and obtain witness coverage within five minutes.
- Page on conflicting histories, verification failures, lost writer fencing or an hour consuming 10% of the request error budget. Freeze discretionary releases when the budget runs out.

Export OpenTelemetry traces, metrics and structured logs to a realm-local collector. Correlate commands, attempts, event references, worker leases and provider receipts by opaque IDs. Exclude prompts, claims, documents, credentials and raw policy inputs. Monitor oldest undelivered outbox age, stale leases, signature failures, replica lag, object repair backlog, budget reservations and backup age. Route each alert to a named on-call owner with a runbook and test alerts quarterly.

## Recovery and releases

Back up every enabled dependency including data, object versions, retained policy and schema bundles, trust history, witness receipts and wrapped recovery material. High-availability requires continuous PostgreSQL log archiving, daily encrypted base backups and a separate administrative recovery domain. Test recovery keys under dual control where declared.

High-availability targets zero loss of acknowledged commits on a single-zone outage and zero loss of protected groups on whole-site loss. Allow at most five minutes of lost ordinary unprotected data and target restoration within four hours. Measure against the newest consistent verified point. Recovery targets never authorize skipping a failed check.

On every restore, run these steps. Exercise them quarterly for high-availability.

1. Isolate the target and fence the previous writer, workers and dispatcher. Start read-restricted with outbound effects disabled. Obtain current retention holds, erasure tombstones, custodian mandates and source receipts independently of the restored database. Suppress uncertain or erased material before user access, indexing or cache rebuild.
2. Compare verified group heads to all available recorder, client, witness and provider receipts. Recover and verify missing committed groups. Conflicting or irrecoverable signed histories stay frozen. Even when the latest witness matches, treat the period after the last provably complete group through the outage as uncertain. Keep affected permissions and effects blocked.
3. Advance the recovery generation above every known generation using independent custody or establish a fresh authorized recovery identity when counters cannot be trusted. Bind all new grants, sessions, attempts and dispatch tickets to that generation. Require gateways to reject old generations before reconnecting. Revalidate live duties, grants, revocations, holds and open votes against the competent authorities. Require fresh positive authorization where the prior state cannot be established.
4. Reconcile every uncertain commitment with the provider and independent receipts before retry, preserving original operation IDs and outstanding exposure. Rebuild views, verify coverage and compare a retained-state replay. Record holes, hold affected scopes and require accountable recovery sign-off before releasing unaffected scopes. Never recreate a missing signed event from recollection.
5. Test a removal immediately after the backup, a lost dispatch response, an expired acting appointment and a deletion during recorder outage. The old officer and disconnected worker remain fenced, no second payment is sent, no erased value becomes visible and any unprovable obligation stays quarantined. Preserve the report and actual recovery times.

Deploy signed immutable images by digest. Rehearse additive migrations against a restored snapshot, run old and new readers against identical event fixtures and compare replay results. Drain incompatible workers before enabling new command formats. Retain prior readers for historical evidence. Roll back binaries only while stored formats remain compatible. Otherwise block writes and apply a reviewed forward repair.

## Capacity acceptance

For high-availability run a one-hour synthetic workload against ten million existing events, 500 workers and 1,000 concurrent subjects at 100 commands and 500 reads per second. Include 10% duplicate submissions, contention on one subject and a five-minute double-rate burst. Repeat with a writer failover, a worker crash after dispatch and a witness outage. Record hardware, artifact sizes, traffic mix, lock waits, signing latency, recorder lag and recovery times. Require baseline objectives under normal load, no conflicting accepted revisions or duplicate confirmed effects, explicit handling of uncertain outcomes and backlog recovery within 15 minutes after dependencies return.
