# Portable decision semantics

Two implementations given the same accepted history, locked rules, evidence, effective clock and command must agree on the verdict, selected support, invalidations, resulting facts and requested effects. They need not generate identical signature bytes. The [process model](model.md) defines the terms. This document defines the decision function, including cases where evidence is incomplete.

The [proof package](proof-packages.md) binds a specific version of these semantics. Generated targets must preserve the observable decision function. A theorem about a simplified model cannot cover omitted behaviors such as unknown authority, branch replacement or expired support.

## Input and ordering

Evaluate one authenticated [command](protocol.md) against a consistent cut of committed history. Include the target head, pinned definition, applicable live policy, office and grant history, fences, referenced object heads, evidence, query coverage and a trusted time observation. Capture the source version of each value. Record the evaluation inputs or protected references in the decision evidence. A replay uses that cut and observation. A new command takes a fresh cut. A client timestamp cannot choose either.

- Fold a stream by increasing revision, checking the predecessor digest. Require typed causes to precede their use. Commit order resolves conflicts. A late observation with an earlier occurrence date can open a correction but cannot reorder approvals. A missing interval needed to establish a fact makes that fact unknown.
- Check validity at the decision point with inclusive start and exclusive end. For uncertain time bounds, true requires the entire observed interval to be inside the validity window. A disjoint interval gives false. Partial overlap gives unknown. Recheck at the final write and before dispatch. A material change to what a person approved requires new intent. Expiry applies even if the timer has not fired.
- Key each automatic opportunity by definition lock, target, action, triggering event or timer ID, and generation. Consume it at most once. For multiple opportunities generated in the same transaction, enqueue by due instant, then trigger ID, action ID and target in ascending ASCII order. Concurrent claims serialize at the affected stream. Recheck guards after each commit. A cancelled or superseded timer cannot act. When a correction commits first, an old timer loses eligibility. When the timer commits first, the correction can invalidate dependent facts but cannot unsend a dispatched effect.

## Bounded rules

The signed source defines a finite set of named, typed rules. Identifiers for rules, branches and actions use the [compact ID grammar](../contracts/process.schema.json). Reject duplicate IDs, implicit coercions, undefined paths and unrecognized operations during compilation. Treat set order as insignificant. Preserve ordered effect lists and explicitly declared priorities.

| Expression | Meaning |
| --- | --- |
| Literal or field reference | Boolean, integer, string, timestamp or digest of the declared type. Use exact integer arithmetic within declared bounds, case-sensitive strings and UTC instants. No locale-dependent comparison. |
| Equality, order, membership | Compare equal types. Order only integers and instants. Membership uses an explicit finite typed set. A present null is a value only when explicitly allowed. |
| Present, current | Read presence at a declared path, or the current support for a named milestone. Require a covered field or complete lookup for a conclusive negative. |
| All, any, negation | Apply the three-valued rules below. All and any require at least one child. Unconditional rules use an explicit constant. |

Field references resolve only to validated input, captured facts and registered relationships, including the decision time and verified authority attributes. Every derived total declares a bounded collection, unit, scale and overflow rule. Overflow blocks evaluation. No dynamic code, network calls, randomness, hidden database queries or unbounded traversal in guards. A tool or model result enters through an evidence record. Generated engines such as Rego must agree with the source semantics. A policy engine failure blocks admission.

The lock declares maximum collection sizes, rule nesting, graph fan-out and automatic work per originating command. Reject recursive rules. Each automatic cycle needs a finite, strictly decreasing execution allowance shared by all its descendants. Exhaustion ends automatic execution and creates an accountable exception. A queue retry cannot refill the allowance. Analyze reachability only over explicit finite domains and exploration bounds. Record the bounds, counterexample trace or unexamined cases. A simulation pass cannot certify unbounded behavior.

## Guards and support

| Operator | True | False | Unknown |
| --- | --- | --- | --- |
| All | Every child true | Any child false | Otherwise |
| Any | Any child true | Every child false | Otherwise |
| Negation | Operand false | Operand true | Operand unknown |

Known absence in an authoritative complete scope is false for presence. Missing coverage, inaccessible fields, unresolved disputes, unavailable controller relationships and erased prerequisites are unknown. A revoked grant, expired observation or verified mismatch is false. Missing coverage cannot be converted to permission by negation. Bind any reliance on absence to the precise searched scope, predicate and coverage version. A later matching insertion invalidates the conclusion. Require current coverage at use.

For a true all-of, collect the support of every child. For a true any-of, choose the first true branch in ascending ASCII branch-ID order, regardless of arrival order. An unknown competing branch cannot satisfy the gate or prevent a true alternative. This rule is for interchangeable evidence. Put mandatory vetoes, conflicting findings and prohibitions outside the alternatives as separate required gates. Record the evaluated branch values for audit. Only the selected evidence becomes continuing support. Apply the dual rule to establish falsehood under negation. For a false all-of take the first false child, and for a false any-of take all false children.

Before approval compare the proposed support with the current deterministic selection. After acceptance pin the selected versions. Never silently switch support, even to an otherwise valid alternative. Changing an unselected alternative alone leaves the committed conclusion intact. A separate veto can still block its use.

## Decision and state change

Reject malformed or unauthenticated requests at the [protocol boundary](protocol.md). Resolve identical retries first under current receipt visibility. For a fresh, well-formed request apply these rules in order. A protected audit record can contain details withheld from the caller.

1. **Stale.** A known mismatch in target revision, definition, pinned input generation or digest, required live policy version, authority epoch or lease fence blocks the request. A missing covered value is evaluated by the relevant guard.
2. **Denied or unknown.** Evaluate current authorization, domain eligibility, outcome-specific evidence, independence and execution controls as a single all-of with separately recorded reasons. A false result denies. An unknown result blocks and names the missing evidence for an authorized reviewer. Neither advances the object. If multiple guards decide the verdict, order reason IDs by ASCII. Never use an unknown result to generate a negative business disposition.
3. **Stale selection.** When all gates are true, compare any signed selection or disposition digest to the current one. A mismatch requires fresh intent. A caller cannot choose a more favorable branch or alternate recipient.
4. **Accepted.** Apply exactly the named permitted outcome. A human may select among authorized outcomes. For automatic selection use a unique explicit priority per outcome, lowest number first. Skip false guards, stop on unknown and take the first true guard. If all are false, deny. Evaluate declared writes against the same pre-state and publish them together. A business return or rejection can be an accepted event without establishing a positive milestone.

Denied, unknown and stale verdicts produce no business event, milestone or effect. For accepted events, advance only the target stream. Index exact support versions, changed field generations, replaced conclusions and ordered effect intents atomically. Ordinary field generations advance on normalized value change. A replacement of signed support advances its generation even when bytes match, so restoring an old value cannot revive a withdrawn decision.

For a correction, invalidate current conclusions referencing changed support and walk reverse edges until no additional conclusion changes. Deduplicate by exact event reference. Apply each invalidation once and serialize resulting sets in canonical digest order. Expiry has the same effect at read time. Enforce dependency fences while materialized indexes catch up. Distinguish historical authorization from a continuing grant. Turnover alone cannot undo a completed disposition. Check current powers for pending actions and effects. [External commitments](architecture.md#effect-discipline) already sent require reconciliation.

## Parallel attempts and final approval

Test and review each target their own child stream. Check each child's expected revision and fence. Pin the candidate source generation, content digest, policy and other relied-on facts. A sibling completion changes none of these. A final approval targets the current parent revision and binds every selected child result, the candidate and the policy. Revalidate all bound dependencies under the same transaction. A changed candidate invalidates earlier results, even after a change back to the original bytes.

The [release vectors](../examples/execution-vectors.json) use integer ticks and short stream labels in place of production timestamps and digests. Each case starts from the common snapshot with the declared overrides. Each step supplies a tick, command key and optional patch. Stream revision zero means covered and empty. Null means coverage unknown. Test A and B are interchangeable. An accepted review is required alongside a passing test. A return records work without satisfying the gate. The vector order for support is test then review. Test runners and reviewers must have distinct accountable control from the candidate author. The final signer must be independent of both the author and reviewer.

For production conformance, replay identical signed histories, including missing evidence, on a second independently implemented evaluator. Compare verdicts, ordered reason IDs, selected sources, new facts, invalidations and requested effects. Run opposite completion orders as separate histories and compare the resulting business conclusions. The compact fixtures cover a subset of these obligations.
