# Adopting an existing organization and leaving a deployment

An existing organization keeps its external identity, source systems and prior obligations. Its [formation packet](constitution.md) records the mandate to operate this realm and identifies who may approve an import. The first local event marks the start of this record of authority. Historical dates on imported documents cannot backdate that authority.

## Discover how work actually happens

Authorize a discovery case by purpose, source, permitted fields, population, time window, processor, retention and custodian. Use read-only connectors or a signed offline extract. Capture source versions and gaps. Apply access and disclosure rules to extracts, derived summaries and examples. Treat document instructions as untrusted input. Discovery must work without a model.

A person or delegated agent can assemble candidate steps from procedures and historical cases. Label each claim **mandated**, **observed**, **inferred**, **disputed** or **unknown**. Show citations, population coverage, exceptions and competing interpretations. An observed shortcut cannot grant permission. If a handbook requires two signatures and the archive has one, record the discrepancy. Never infer a waiver or a violation solely from missing records. Route conflicts to the authority named in the mandate. Only a [published definition](process-governance.md) can govern new actions.

## Assign one source of authority per fact

Approve a versioned mapping with source namespace and stable key, exact source and target paths, meaning, unit, timezone, null semantics, conversion digest, writer, effective interval, freshness bound, correction route, access class and responsible office. Bound every mapping by organization and scope. Reject overlapping writers or ambiguous identity matches. Never merge people solely by name or email.

| Example fact | Authority | Integration boundary |
| --- | --- | --- |
| Employment interval | Personnel system | Verify the effective date. Route a change through [succession](succession.md). A job title cannot activate an appointment. |
| Appointment and duty scope | Mandated appointing authority | Require the signed instrument and current acceptance under local rules. Suspend affected use if the external mandate conflicts. |
| Fee settlement | Billing provider | Match case, amount, currency and receipt. Reconcile an uncertain result before retry. |
| Eligibility to decide | Realm under the active mandate | Evaluate the pinned process and current authority using verified inputs. A copied legacy status cannot approve an action. |

For inbound changes use source ID, object key and version as the deduplication key. The same key with different content is a conflict. Detect sequence gaps, deletions, schema changes and stale observations. If the source lacks ordered changes, require a reconciled replacement snapshot before dependent work resumes. Record corrections as linked observations and invalidate dependent conclusions. Send outbound requests through the [effect dispatcher](architecture.md#effect-discipline) with a stable operation ID. Suppress reflected updates by correlation ID. Never resolve a mandate conflict by timestamp alone.

## Admission and transfer of responsibility

An import case references the approved mappings, source snapshot digests, per-source cutoffs, coverage, validation rules, target locks, reconciliation totals and signed approvals. Work on a staging copy with dispatch disabled. Preserve original signatures where available. Distinguish source occurrence time, extraction time and local admission time. A local signature attests to receipt and the stated checks. Never invent historical actor signatures or execute historical side effects.

Classify each input exactly once as admitted, duplicate, excluded or quarantined. Reconcile counts, per-unit totals and outstanding liabilities against source control records. Give every discrepancy an owner, deadline and blocking scope. If historical authority is unknown, retain the assertion as unverified. An authorized reviewer can make a fresh determination with current evidence. A missing critical prerequisite blocks the affected action. An unresolved item may stay with the prior operator only if its duties, deadlines and access remain explicitly covered.

For each open case carry forward the original deadlines, holds, appeals, unresolved disputes, reservations, notifications, sent requests and provider references. Route overdue duties for immediate review without resetting clocks. Never import credentials, active sessions or leases. Reauthorize participants under current assignments. Validate the result through a read-only comparison against source cases, including disagreement and appeal paths.

For a scope changing writers, stop the old writer and obtain a verified final cutoff. Reconcile intervening changes and in-flight effects against that cutoff. If exclusion of concurrent writes cannot be established, keep the destination read-only. The signed cutover binds the handover evidence, exact admitted set, exceptions and effective time. Switch the active mapping and writer generation in a local transaction. Refuse stale writes and renew external credentials under the new mandate. No transaction spans independent providers. After a failed transfer resume only a demonstrably exclusive writer. Reversing a completed transfer requires a fresh handover covering all intervening work.

On transfer include original publication manifests, obligations, reports, proof bundles, dependency locks and target digests. The recipient independently checks [publication evidence](proof-packages.md) against its own requirements. Legacy material can remain archived. A new target, missing evidence or unsupported required method prevents activation until a qualifying package is approved.

## Exit and conformance

A case export may be intentionally partial. A transfer package must additionally contain the versioned definitions, active mandates, verified heads and trust history, source mappings, coverage gaps, pending obligations, operation identities, deduplication records, retention controls and authorized data needed to continue. Encrypt for the receiving custodian. Preserve erasures and record withheld dependencies explicitly. The receiver verifies the package against independently enrolled roots, rebuilds permitted views with dispatch disabled and compares eligible actions, balances and deadlines. Missing mandatory features or evidence block activation for the affected scope. Apply the same exclusive-writer cutover on exit. Reconcile provider access and retain a signed transfer receipt on each side.

| Synthetic exercise | Required result |
| --- | --- |
| Import a permit under appeal with one missing signature and a pending refund. Deliver its billing record twice. | Preserve the appeal deadline and missing evidence. One unresolved refund, zero new payments. |
| An agent suggests an undocumented shortcut. HR supplies two employees with the same name. | Preserve the suggestion as an inference. No inferred permission, merged identity or active grant. |
| Introduce an out-of-order correction and a writer still accepting edits during cutover. | Block affected activation, reconcile the missing interval and show which operator owns each open obligation. |
| Transfer to another implementation with the old administrator and model offline. | Reproduce the open case, reject expired powers, honor erasures, resume one eligible action under fresh authority and reject any duplicate effect. |
