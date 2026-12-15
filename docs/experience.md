# Operator and participant experience

## Personal wallet

Offer **Create wallet** and **Link this device** before asking for any service address. Creation works offline. The first action creates a self-certifying DID under local control. Show its type, document, latest verified history, publication status, storage locations and key rotation and recovery options. Distinguish local verification from public discoverability. Explain which identifiers and endpoints become visible before a person opts into publication. Keep private discovery as the default.

After creation, recommend a second trusted device. The [wallet pairing flow](did-wallet.md) must work between different applications and origins. For example, select **Devices → Show pairing QR** on a Mac and scan its temporary QR code from **Link this device** on a phone. Offer an equivalent private invitation for someone who cannot scan. The phone verifies the identity, generates its own key material and proves possession. Show the requested powers and the comparison step before the authorized device approves. Never request the original signing key or make a recovery download a prerequisite for linking.

Show device enrollment, verified storage discovery and successful synchronization as distinct results. Report unavailable replicas, pending uploads and stale authority separately. List each device, its permissions and the current device clearly. Explain what revocation can prevent, which providers have acknowledged it and why previously downloaded data cannot be recalled. Warn before losing the last means of recovery. Keep an alternate recovery route available for loss of all devices.

## Realm selection

The console serves one selected realm at a time. Every realm screen shows the active realm, acting principal, current delegation and data freshness. Switching realms clears search, subscriptions, cached records and selections. Deep links resolve under current authority. The API enforces visibility on records, counts, suggestions, previews and exports.

## Found and maintain an organization

Show the founding packet fingerprint, article redlines, required signatures, appointments, independent custodians and any uncovered vacancy on one review screen. Each party can verify, decline or withdraw before activation. Offer accessible signing alternatives at equivalent assurance. Give each party a signed receipt and show exactly when powers begin.

The constitution view separates enduring offices from current occupants. Trace an appointment to its mandate and display powers, acting limits, next review, term, fallback and conflicts. Show a proposal’s electorate, weight source, quorum, dissent, challenge deadline, delay and execution receipt to authorized observers. Label a passed decision awaiting execution separately from an executed decision. Display changed constituencies side by side before signing an amendment.

A handover preview lists expiring access, affected agents, assignments, case deadlines, unsent actions and external mandates. Show pending revocation receipts and uncovered duties until resolved. Keep causes and supporting personnel evidence restricted. Provide notice, response and challenge controls through an independent channel even if ordinary login is suspended.

For each duty show its coverage deadline, inquiry window and authority expiry separately. Let the person register leave, request scoped coverage, confirm availability or contest a report. Flag undelivered notices and service outages as uncertain. Show who can cover work now, which powers remain with the incumbent, when acting authority ends and who reviews a disputed return. Require an explicit disposition before a new transfer of discretion.

## Adopt or transfer existing work

The [adoption workspace](adoption.md) opens in read-only mode. Compare the documented mandate, observed steps and proposed definition side by side. Link each difference to permitted sources and unknowns. Let an operator resolve ambiguous identities, assign exceptions and inspect the authoritative writer and freshness for each field. Show unresolved discrepancies separately from failed imports.

Preview cutover by scope with old and new writers, final cutoffs, open obligations, due dates, pending external effects and evidence of exclusive control. Explain any blocked scope and who retains responsibility. The exit view previews withheld dependencies and the receiving implementation's comparison report before enabling transfer.

## Design a process around an object

Start with **What are we responsible for?** A designer names an object, describes its purpose and defines its sections, relationships, sensitivity and retention. A catalog distinguishes editable drafts from published versions. Opening a published version shows its exact rules. Editing creates a successor draft.

Three synchronized views edit one definition.

| View | Authoring interaction |
| --- | --- |
| Object | Select a field to see who may read or amend it, which evidence establishes it and which milestones depend on it. Preview each participant's form using synthetic values. |
| Lifecycle | Add an action once. Connect its named outcomes to prerequisites, labeling whether any or all are required. Distinguish automatic triggers from actions that become available. Show return, rejection, cancellation and correction paths. |
| Authority | For each action choose person, agent or system eligibility, scoped assignment or relationship, required grant, independence constraints and proof. Show who can appoint, revoke and substitute. |

Selecting an action reveals its trigger, inputs, guards, evidence requirements, possible outcomes, external effects and deadline. A deadline specifies timezone, calendar and escalation recipient. An overdue action never silently becomes approved. Operational retries stay in execution details.

Designers must be able to answer these questions from the same views in all three applications.

| Object | Evidence and action | Consequence of correction |
| --- | --- | --- |
| Software release | Independent runner tests the exact artifact before the release owner approves publication. | A replacement artifact requires fresh tests and approval. |
| Civilian permit | Assigned examiner reviews submitted plans. The applicant may correct a returned section. | A revised drawing reopens dependent findings while retaining unrelated fee evidence. |
| Property purchase request | Purchasing compares bids and a separate budget owner approves a specific vendor and amount. | A price change invalidates authorization. An order already sent requires reconciliation. |

## Iterate with an agent

Open a [change case](process-governance.md) directly from a bottleneck, a published definition or its own governance history. Show the active governing version, target version and selected draft side by side. A person can ask the agent to change one rule, see the proposed patch in plain language and on the graph, accept individual edits, fork an alternative, request clarification or continue manually. Show each revision’s author, assumptions, unresolved comments and parent links. Keep the conversation separate from formal approval.

Compare identical scenarios across branches. Explain changes to who can act, which evidence is required, which previously blocked paths now succeed and which existing cases remain untouched. Historical comparison requires separate access and shows unknown outcomes. Provide a dedicated review screen with the exact packet, signature scope, expiration, authority and activation date. Offer return, reject and sign actions only to eligible participants. Show why an approval went stale and link to the new case when re-review is required.

## Simulate and publish

Run a scenario against a fixed draft, synthetic principals, sample objects and a controlled clock. The simulator uses the production decision logic with isolated state and fixture responses. Disable external delivery, production credentials and real work offers. Show available actions, blocked reasons, affected milestones and predicted effects after every input. Branch from any point to compare outcomes.

Before publication, show the semantic diff, changed authority, newly disclosed fields, affected live objects and simulation results. Link errors directly to offending rules. Block unresolved references, unreachable required outcomes and failed mandatory scenarios. Require an authorized human to sign the exact packet under the [publication rules](process-governance.md). Display self-managed approval distinctly from independent review and identify which independence checks were performed. Live objects retain their pinned definition unless separately migrated under recorded authority.

Show the required and achieved [technical level](proof-packages.md) separately from reviewer independence. For each property show the actual claim, affected steps, evidence method, coverage bounds, assumptions and verifier. Link a failed claim to the smallest available failing trace. Label unknown and unsupported checks explicitly. Identify the reviewed and executable digests. Disable signing on mismatch or missing evidence. Explain what remains outside the proof even after a successful check.

## Work and decisions

The inbox groups work offers by objective, due time and risk. Each offer explains why the principal qualifies and what evidence is missing. An execution claim obtains a fenced lease. A durable human review assignment persists independently of a short submission lease. Losing the lease disables submission, preserves permitted draft input and offers a refresh. The server rechecks authority, lease and object version on submission.

The object page shows current milestones, outstanding questions and an ordered history. Separate **Record finding**, **Request correction**, **Approve** and **Reject** where permitted. Before a consequential decision, present the exact version, changed fields, recipients, evidence, unresolved objections and intended effect. Require explicit confirmation and any additional origin proof. Changed inputs discard confirmation and require renewed review. Show acceptance separately from delivery. On timeout, retrieve the original command receipt before offering retry.

Each decision supplies a receipt, a disclosable reason and applicable review rights. Where authorized, an affected person submits an appeal referencing the decision and additional evidence. Display the deadline and whether execution is stayed. Route to an eligible independent reviewer. Uphold, amend or remand through a linked event. Preserve the original and show any required remedy for completed effects.

## Mission operations and evidence

The mission view compares target, baseline, observed result, measurement window, source and accountable owner. Drill into competing proposals, work, cost, blockers and outcomes. Distinguish agent predictions from observed results. A pause control stops new dispatch within its displayed scope and lists in-flight effects requiring follow-up. Resumption requires fresh authorization.

The evidence inspector traces a result through events to inputs, acting principal, assignment, grant, policy decision, object version, signatures and independent review. Provide both a causal graph and a readable chronological table. Label verified integrity, disputed claims, missing material and superseded findings separately. Export a permitted evidence bundle with verification instructions and explicit coverage limits.

## Interaction acceptance tests

Run all three examples with synthetic records in browser automation and repeat critical decisions with a keyboard and screen reader.

1. Author and simulate each example in the table editor without dragging. Confirm the canvas and table compile identically. Advance a deadline and verify zero external calls.
2. Open the same offer in two sessions. Only the valid lease holder can submit. Revoke authority during confirmation and verify no accepted action or effect.
3. Change a governing field while approval is open. Identify stale evidence, retain unaffected milestones and require a new decision.
4. Appeal a denial. Exclude the original reviewer, enforce the configured stay and show both decisions on the receipt history.
5. Switch realms and revisit a restricted deep link. Verify no title, count, attachment or cached preview leaks.
6. At 200% zoom and narrow width, complete review without clipped controls. Require visible focus, text equivalents for every status, announced validation and asynchronous changes, focus restoration after dialogs, and error links to fields. Never require color, hover or a pointer to interpret a decision.
7. Ask the agent for two alternatives, select one with the keyboard, return it for changes and resume in a new session. Verify that the final signature binds only the reviewed revision. Repeat while editing the change process itself.
8. Simulate an identity-provider outage during an inquiry. Verify that the affected person can challenge through the alternate channel and no duty transfers solely from silence.
9. Walk an open case through the adoption and exit exercises. Identify the current writer, unverified history, original deadline and unresolved operation without opening a restricted personnel record.
10. Create and inspect a DID offline. Verify that private setup emits no public advertisement. Opt into discovery and resolve the same identity through an independent peer.
11. Pair a phone from another origin using the Mac's QR code. Repeat without a camera. Reject a substituted, expired or reused invitation and a mismatched comparison. Check that cancellation grants no new access.
12. Turn off the Mac and the original host. Open an existing encrypted file through a surviving replica, authorize a new write and link a replacement under the same DID. Revoke one device and verify that a fresh operation from it fails once the revocation is effective. Make stale revocation information visible and block actions requiring fresh authority.
