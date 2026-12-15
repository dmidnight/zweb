# Cooperative work and organizational memory

The same authority and evidence rules apply to human-only work and automated work. A realm can operate with no model, network peer or inference scheduler. The scheduling requirements below apply when automated workers are enabled. A principal is a person, agent, or system. A model is a replaceable resource. A signed event identifies the accountable principal and records the relevant execution environment, even when several principals use the same model.

## Mission and decision rights

The governing body publishes a versioned mission with measurable objectives, explicit prohibitions, priorities, budget ceilings, escalation owners, and review dates. Each objective defines a baseline, target, units, population, measurement interval, authoritative source, computation, and checks for unintended consequences. Freeze the denominator and treatment of missing observations before accepting results. For example, measure median elapsed time from accepted defect to verified fix alongside reopening rate and unresolved defect age.

Every work offer traces through an authorized action on an object to an objective or standing obligation. Proposals include a hypothesis, expected change, cost bound, acceptance criteria, and evaluation date. A planner can suggest a dependency graph, parallel alternatives, and stopping conditions. The Rust core validates dependencies, rejects cycles, and admits work only within the planner's assignment and grant. A plan cannot change its own constraints. Replanning preserves the original predictions and records why outstanding work was cancelled, retained, or replaced.

A person can pause a mission within their scope. Pause blocks new leases and effect dispatch, fences running work, and surfaces uncertain effects for reconciliation. Resumption requires fresh authorization. The operator sees blocked work grouped by cause, pending decisions, budget exposure, evidence gaps, and observed outcomes. A human performing a step uses the same action contract as an agent. Long human reviews use durable assignments and reminders, with short leases reserved for execution attempts.

## Process improvement

An authorized analyst can open a [change case](process-governance.md) when observed results diverge from the objective. Record baseline, evidence, expected improvement, possible adverse effects and proposed evaluation date. A drafting grant permits versioned edits and sandbox comparisons only. Neither a high score nor an authorized tool connection confers publication rights. After activation, compare measured outcomes with the original prediction and attach findings to the release lineage.

## Placement and cost control

Worker registrations bind a principal to a verified runtime, operator, model family and revision, supported capabilities, tool inventory, resource limits, connectivity, allowed data classes, region, health expiry, and price schedule. Keep provider credentials in the adapter's secret store. Use only authorized automation interfaces and enforce provider quotas across all assignments sharing an account.

1. Derive work offers from current milestones. Pin the input versions actually consumed, artifact digests, policy and definition versions, permitted operations, evidence requirements, deadline and spending limits. Retain the parent revision for traceability. Reveal only discovery metadata to eligible candidates.
2. Exclude unhealthy, unqualified, over-quota, or conflicting workers. The authority checks delegation, data residency, processor approval, tool scope, and independence before comparing performance. Missing required attributes block placement.
3. Order eligible offers by policy priority, earliest deadline, oldest creation time, then stable ID. Within an offer, prefer candidates meeting the deadline, then minimize predicted cost per accepted result using measured duration, price, and acceptance history for comparable work. Use a conservative configured estimate for unknown workers. Record estimates and the selection reason. Escalate infeasible deadlines.
4. In one PostgreSQL transaction, lock the offer and applicable budgets in stable order, recheck eligibility and revisions, reserve the maximum incremental exposure, issue a fenced lease, and enqueue dispatch through the transactional outbox. Bind one active lease to each attempt. Deliberate competing solutions need separate offers and reservations.

Use integer minor currency units per currency and separate counters for tokens, compute time, and external calls. Apply ceilings across realm, objective, principal, and provider. Outstanding reservations plus settled spend plus the request must fit every ceiling. Meter calls at the gateway, cap output and duration, and require another reservation before expanding scope. Reconcile receipts once per provider operation. Retain uncertain charges until reconciled. Exclude uncapped operations from unattended execution.

For example, a worker on a local machine can inspect private build logs. A faster hosted reviewer can receive an approved synthetic reproduction. With 800 cents available and 600 reserved for validation, a 300-cent review waits. If no independent reviewer can see the required evidence, escalate to the designated person.

## Execution and verification

Issue short-lived, audience-bound access for the assigned action. Restrict each sandbox to approved inputs, isolated writable storage, and mediated network access. Treat retrieved documents, tool responses, and agent messages as untrusted data. An instruction embedded in a record cannot expand a grant. Check the current lease fence, revocation, attempt revision, pinned inputs, remaining budget and action policy at invocation and before accepting results or dispatching an effect. On timeout, increment the fence before reassignment. Preserve late outputs for authorized inspection without advancing milestones. Reconcile ambiguous external outcomes before retrying.

Each parallel attempt is a child object with independent revision and idempotency history. A completed test cannot advance the review stream. [Join results](semantics.md#parallel-attempts-and-final-approval) by the exact version and digest of the candidate and all declared dependencies. A later approval must sign the current parent revision and selected results. A stale attempt cannot retry against a new candidate using its old evidence.

The worker submits artifact digests, source references, environment identity, actual spend, assumptions, and results. The runner separately captures execution evidence. Store sensitive artifacts in encrypted storage and commit immutable references. Verification policy specifies deterministic checks, required reviewer qualifications, independence dimensions and disagreement handling.

Record model diversity, isolation of execution environments, source independence and accountable control separately. Compare controller identities through delegation ancestry, operator ownership and shared credentials using approved registration evidence. Mark unverified relationships unknown. Two vendors running for one owner may demonstrate model diversity while sharing one controller. A self-managed owner may authorize low-risk internal work when the published policy explicitly permits it. Display the common controller and first-party assurance on the receipt. Never count it as independent approval or silently relax a missing control.

For a software change, have a reviewer derive acceptance tests from the specification before seeing the author's conclusions. A separate runner exercises the exact candidate in a clean environment against a pinned baseline. Require a signed verdict bound to that candidate, test suite, and evidence. Changed inputs invalidate dependent verdicts. A disagreement opens a resolution action with both findings preserved. Only an authorized decision can advance the milestone. A signature establishes provenance. Correctness depends on the checks performed.

## Memory and feedback

Each assertion records its subject, source events, evidence, author, observation time, effective interval, classification, allowed purposes, uncertainty, and supersession links. Keep observations, hypotheses, decisions, and measured outcomes distinct. Contradictory claims coexist until an authorized resolution. Indexes are rebuildable. Apply access checks before retrieval and again before disclosure, including summaries and derived embeddings. Inherit the most restrictive source controls unless an authorized transformation explicitly permits narrower disclosure.

Deliver a bounded context bundle containing the objective, relevant decisions, selected source revisions, open disputes, and evidence links. Record the bundle digest and retrieval cutoff. Revalidate dependencies at commit. On correction, mark affected conclusions stale, reopen dependent reviews, and prevent reuse in decisions until reassessed.

For example, procurement predicts a replacement appliance will save $90 per unit. A scheduled measurement compares matched installation cohorts after five years. If verified service costs rose $340 per unit, record the observed $250 net increase, exclusions, sample size, and possible confounders. Propose a revised purchasing criterion for approval. The measurement alone cannot rewrite procurement policy.

## Acceptance probes

| Exercise | Required observation |
| --- | --- |
| Two schedulers race for the last available budget | Exactly one affordable reservation commits. Replay produces no duplicate charge. |
| A disconnected worker returns after reassignment | The stale fence cannot commit a result or dispatch an effect. |
| Two reviewers share a prohibited controller | Verification stays pending and identifies the unmet independence rule. |
| Test and review finish in opposite orders | Both orders retain the same eligible support and final business outcome. |
| A candidate changes and later returns to the same bytes | Results from the prior generation cannot authorize the new one. |
| A source correction lands during review | The old verdict cannot satisfy the revised milestone. Unrelated milestones remain valid. |
| A private document requests external upload | The gateway denies the call, and no protected content enters the hosted context. |
| A provider disappears mid-call | Exposure stays reserved until reconciliation. A replacement receives only authorized context. |
| A target improves while a guardrail deteriorates | The report shows both observations and requires review before declaring success. |
