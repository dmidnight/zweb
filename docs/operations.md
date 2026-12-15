# Operating a realm

A realm serves one organization. The operator manages infrastructure independently. The records custodian owns retention and recovery. Each deployment declares its operators, trust roots, [capabilities and assurance](profiles.md), allowed network destinations, data residency, retention policy, recovery procedures and dependencies in a signed deployment manifest. Reject startup if realm identities disagree across stores, keys or configuration.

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

Apply restrictions immediately at local commit. While the recorder is unavailable, deny any gain of power or release dependent on the uncertain interval. Return a pending status until protection is established. Record a protective stop locally even during an outage. Require the same coverage for the release attempt itself before contacting a consequential provider. Reconcile recorded attempts with no terminal receipt, including those whose network send may never have occurred.

## Failure handling

The API acknowledges acceptance only after committing the event, command result and outbox entries together. Verify required encrypted objects are durably stored before referencing them. Collect unreferenced uploads after checking outstanding reservations and retention holds.

| Condition | Required behavior |
| --- | --- |
| Database leader unavailable | Fence the old writer before promotion. Reject mutations until leadership is proven. Clients retry with the original idempotency key. |
| Signer, policy or required identity check unavailable | Stop affected commands and external dispatch. Serve reads only with valid authorization and display the last verified revision. Complete missing receipt signatures from committed groups on recovery. |
| Clock, contact channel or identity service impaired | Check the last trusted time, uncertainty and delivery evidence. Do not treat an outage as human silence. Pause affected notice windows and resume only under the applicable continuity rule. Never extend a grant or acting term. If validity cannot be proven across the uncertainty interval, block use. |
| Projection behind | Report its coverage. Rebuild from events. Never authorize a change using stale prerequisites. |
| Worker lost during an external call | Expire the lease and reject late completion from the old holder. Reconcile the provider receipt before retry. Route ambiguous outcomes to human review. |
| Witness unavailable | Queue checkpoints durably. Display unwitnessed coverage and hold operations requiring independent confirmation. On conflicting receipts freeze writes and preserve both histories for investigation. |

Dispatchers bound retries with backoff and jitter. Quarantine exhausted jobs with the original delivery identity. An authorized redrive records the operator and reason, checks current authority and reuses that identity. A realm emergency stop suspends new external effects including retries. It cannot retract dispatched calls.

## Recovery and releases

Back up every enabled dependency including data, object versions, retained policy and schema bundles, trust history, witness receipts and wrapped recovery material. High-availability requires continuous PostgreSQL write-ahead log archiving, daily encrypted base backups and a separate administrative recovery domain. Test recovery keys under dual control where declared.

For high availability, verify that acknowledged commits survive single-zone loss and protected groups survive whole-site loss. Treat any uncertain history as a gap requiring reconciliation.

On every restore, run these steps. Exercise them quarterly for high-availability.

1. Isolate the target and fence the previous writer, workers and dispatcher. Start read-restricted with outbound effects disabled. Obtain current retention holds, erasure tombstones, custodian mandates and source receipts independently of the restored database. Suppress uncertain or erased material before user access, indexing or cache rebuild.
2. Compare verified group heads to all available recorder, client, witness and provider receipts. Recover and verify missing committed groups. Conflicting or irrecoverable signed histories stay frozen. Even when the latest witness matches, treat the period after the last provably complete group through the outage as uncertain. Keep affected permissions and effects blocked.
3. Advance the recovery generation above every known generation using independent custody or establish a fresh authorized recovery identity when counters cannot be trusted. Bind all new grants, sessions, attempts and dispatch tickets to that generation. Require gateways to reject old generations before reconnecting. Revalidate live duties, grants, revocations, holds and open votes against the competent authorities. Require fresh positive authorization where the prior state cannot be established.
4. Reconcile every uncertain commitment with the provider and independent receipts before retry, preserving original operation IDs and outstanding exposure. Rebuild views, verify coverage and compare a retained-state replay. Record holes, hold affected scopes and require accountable recovery sign-off before releasing unaffected scopes. Never recreate a missing signed event from recollection.
5. Test a removal immediately after the backup, a lost dispatch response, an expired acting appointment and a deletion during recorder outage. The old officer and disconnected worker remain fenced, no second payment is sent, no erased value becomes visible and any unprovable obligation stays quarantined. Retain the recovery decision and supporting receipts.

Deploy signed immutable images by digest. Rehearse additive migrations against a restored snapshot, run old and new readers against identical event fixtures and compare replay results. Drain incompatible workers before enabling new command formats. Retain prior readers for historical evidence. Roll back binaries only while stored formats remain compatible. Otherwise block writes and apply a reviewed forward repair.

## Concurrent recovery

Exercise duplicate submissions and concurrent updates against the same subject during writer failover, a worker crash after dispatch and a witness outage. Reject conflicting revisions, prevent duplicate effects and reconcile uncertain outcomes against signed receipts before resuming work.
