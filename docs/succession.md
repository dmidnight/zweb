# Offices, succession and continuity

An office belongs to the organization. An appointment is an office-specific assignment held by one principal for a defined interval. A person can leave an office while remaining an employee, member, applicant or holder of another office. Terminate each relationship on its own authority. Preserve the principal's identity and historical signatures. Never give a successor the former holder's private keys, login, personal mailbox or unreviewed permissions.

## Define the succession rule before the vacancy

The active constitution K identifies who may appoint, suspend, remove, hear challenges and fill vacancies for each office or office class. Bind each rule to a published [process](model.md) and record its scope, eligible principal kinds, qualifications, evidence sources, independence checks, notice channels, deadlines, temporary powers, escalation route and decision threshold. Changes to the rule follow the [change process G](process-governance.md). A personnel decision under the existing rule leaves K and G intact.

An appointment records its ID, realm, office and seat, principal, scope, authorizing event, acceptance, start, exclusive end, constraints and authority epoch. A roster version commits to the appointments and eligible seat set in a stated scope. Pin every affected scope, including the governing body and any seats that could qualify for the decision. A change outside the dependency set leaves the case current. An authority epoch is a monotonically increasing generation for the affected authority scope. Bind grants, leases, approval intents and dispatch rights to the relevant appointment and epoch. Check both the interval and the epoch on use, even if a scheduled expiry event is late.

At nomination, an authorized decision maker independent of the proposed holder and beneficiary must verify the proposed holder's identity, qualification, scope and conflicts. Obtain required appointment decisions and explicit acceptance before activation. For workloads, verify the approved operator and workload binding. Keep one substantive holder per exclusive seat. For temporary coverage assign acting powers at the duty level below that seat. A planned successor may accept in advance but gains no early access. The departing holder's release, password or signature must never be the only path to replacement.

### Coverage is per duty

A critical duty declares a stable ID, scope, calendar and time zone, maximum interruption, responsible office, qualified backup office, permitted powers and exemptions. Resolve the incumbent from the live appointment. K names the appointing authority, required evidence and freshness, notice and response windows, independent adjudicator, escalation contact, emergency limits, maximum acting term and expiry disposition. Reject a continuity claim with missing values or an untested backup.

For exclusive duties, enforce at most one effective holder per seat, duty, scope and instant. Normalize scopes to disjoint units such as district IDs before assignment. Reject overlap or indeterminate containment. An acting order references the incumbent appointment and a closed list of units for a bounded interval. In the same transaction suspend those incumbent units and activate the accepted acting assignment. Advance only affected unit epochs. Keep the incumbent's unrelated review duties live. Any operation spanning multiple units must satisfy every applicable epoch. A later change to a district boundary forces re-evaluation before use.

### Three independent clocks

| Clock | Trigger | Consequence |
| --- | --- | --- |
| Service | Task exceeds the maximum interruption on the service calendar | Offer it to an already authorized substitute. Without such a substitute escalate the gap. No change to the office. |
| Authority | Assignment, lease or grant reaches its exclusive end | Deny further use regardless of timer delivery, network availability or pending inquiries. |
| Inquiry | A required check-in is missed outside approved leave | Open a confidential inquiry. The response window starts only on evidenced notice. No power transfers on timeout. |

Use realm time with a recorded uncertainty interval. For time-bounded authority require the entire uncertainty interval within the authorized term. If the time source fails, hold time-sensitive authority decisions. A late timer cannot extend an expired power. An inquiry pause cannot defer a service deadline.

## Open and decide a succession case

Record the target appointment IDs, expected roster version, applicable rule and K, evidence references, requested scope, proposed effective time, notices, challenges and disposition. An agent or authorized source can submit a report. Only a designated decision maker acting under the rule may change authority. In an involuntary case verify independence from both incumbent and beneficiary. Keep personnel evidence restricted. Operational users see the service impact, effective interval and replacement contact.

| Trigger | Required handling |
| --- | --- |
| Resignation, retirement, transfer or end of term | Verify the effective date and appointment scope. Schedule the cutoff, assign handover duties and confirm successor readiness. A lateral transfer requires independent authorization for the destination. |
| Disability, accommodation request or temporary inability to serve | Offer accessible communication, alternative signing methods at the required assurance and limited delegation where permitted. Disability alone changes no authority. A verified inability to perform defined duties can trigger bounded acting coverage with a review date. Keep diagnoses outside operational records. |
| Unexplained absence | A missed check-in opens an inquiry. Attempt contact through the approved independent channels, log outcomes, respect the response window and seek corroboration. Silence alone cannot establish death or permanent incapacity. Permit narrowly scoped interim coverage when authorized. |
| Reported death | Verify the person and source under K, require independent confirmation and resolve contradictory evidence. A verified death ends the person's eligible appointments through recorded decisions. Family members gain no automatic rights. Preserve any separately governed succession of ownership interests. |
| Dismissal, loss of qualification or compromise | Separate protective containment from permanent removal. An authorized responder may suspend affected access immediately with a reason, expiry and independent review. Investigate suspect decisions using the relevant evidence interval. |
| Retired agent, failed service or lost device | Fence the affected workload, revoke derived access and reconcile unfinished calls. A replacement workload requires fresh enrollment and grants. A person replacing a lost key uses identity recovery without creating an office vacancy. |

### Evidence test for involuntary acting coverage after absence

1. Check the duty calendar, approved leave, open accommodations, current appointment and ordinary substitutes first. An authenticated request for voluntary help can follow a separate delegation rule. A refusal, objection or vote against a proposal cannot supply evidence of incapacity.
2. Deliver an accessible, case-bound notice through the independent channels required by K. Record service receipts, effective delivery times, notice digest, challenge route and trusted time bounds. Duplicate messages through a common failing service are a single route. A failed delivery leaves the notice window unopened. Escalate to the named reviewer for alternative notice under K. Keep an independent response channel available when the main account is suspended.
3. Count only elapsed time after the last required delivery that is demonstrably inside the configured response calendar and covered by healthy clock, identity, notice and response services. Merge overlapping health intervals before counting and exclude gaps and uncertain boundaries. Preserve the interval evidence. A widespread provider failure opens a service incident. It cannot generate a batch of adverse personnel decisions.
4. Once the full window elapses, require positive corroboration of the inability to cover a named duty. Bind each report to the case, person, duty, observed interval, primary source, attester, mandate and expiry. Verify source scope and signatures. Collapse common evidence origins and controlling principals. Missed logins, forwarded reports and model inference cannot substitute for the required independent observations. If the person responds, reassess the actual service need. A disputed signal blocks the absence route pending independent resolution.
5. A currently authorized decision maker must sign the exact reason, assignment, duty scope, start, end, evidence commitments, review date and return conditions. Verify independence from the proposed substitute and all beneficiaries through the appointment and delegation chains. Recheck at activation. Missing or conflicting evidence yields a hold or the separate emergency procedure. No absence decision can establish a permanent vacancy.

### Review and restoration

Provide notice, an accessible response path and an independent challenge process. Record whether a challenge stays the decision and who may lift a stay. A beneficiary cannot decide their own succession. A disputed case routes to the specified alternate authority. An interim restriction expires into the explicitly authorized disposition. If required evidence remains unresolved, hold conflicting actions and escalate. No acting appointment silently becomes permanent.

On return, reverify eligibility and resolve outstanding challenges. End acting authority and reactivate the incumbent in one cutover with fresh duty epochs and grants. At acting expiry deny the deputy even during a dispute. Restore an incumbent automatically only where a previously signed return order remains valid and all its conditions still hold. Otherwise hold the units and escalate immediately. If a permanent replacement already took office, require a new appointment decision. Correct a mistaken removal by appending a superseding decision and reviewing intervening work. Never erase the absence or retroactively transfer signatures.

## Atomic cutover and handover

1. Lock the roster and affected authority dependencies in the [kernel transaction](architecture.md). Recheck current K, decision authority, expected roster version, evidence, conflicts and effective time. If contested inputs changed, return for reassessment. Record both when the triggering event reportedly happened and when authority actually changed. A late report prompts retrospective review without silently rewriting history.
2. End or suspend the targeted powers, advance affected authority epochs, increment the roster version and activate any accepted successors. Otherwise record a vacancy. Fence the complete dependent grant tree and execution attempts immediately. A delayed cleanup job cannot prolong access. Reject stale commands from disconnected clients. Preserve unrelated appointments.
3. Remove affected sessions, subscriptions, cached permissions and connector access. Rotate exposed shared secrets, update external signing mandates and verify revocation receipts. For each external mandate register a responsible owner, maximum time to obtain independent revocation confirmation, alternate contact and reconciliation route. Hold affected integrations until confirmed. On timeout escalate to the alternate contact and show the unresolved exposure even after local cutover. Flag previously disclosed data and independently controlled credentials that cannot be recalled.
4. Rebuild work offers from current assignments. Preserve organizational records, deadlines, evidence and received notices. Reassign scoped duties after checking conflicts. A successor reviews a draft and signs a fresh intent. Pending approvals requiring live authority lapse. Completed valid decisions retain original attribution. Escalate any uncovered deadline to the named continuity officer.
5. Recheck queued effects at dispatch. Block those relying on departed authority until independently reauthorized. Preserve stable operation IDs and outstanding reservations for uncertain calls. Reconcile before any retry. A confirmed payment stays recorded. Reversal requires a new authorized action.

Close the case only after each affected capability, obligation, external account and outstanding operation has a verified disposition or an assigned, tracked exception. Export the appointment chain, decision evidence, cutover receipt and unresolved exceptions for independent review.

## Replacing leadership

Where K empowers a board to replace an executive team, the board signs a decision identifying the exact roster, offices, outgoing appointments, proposed slate, acting limits and effective time. Apply the same cutover to all named seats atomically. A missing acceptance blocks a slate requiring complete replacement. A rule permitting vacancies must specify interim coverage. Existing executives cannot veto a valid removal by withholding credentials. The board gains no operational powers merely by removing executives.

Exercise loss of every critical holder, including a sole founder, before relying on the arrangement. Verify that alternate appointing authority, independent reviewers, custodians and organizational records remain reachable without the missing principal. If the normal body cannot act, invoke only the previously authorized contingency route. Preserve the original threshold unless K explicitly specifies an alternative. Without a valid route, freeze affected powers, preserve records and report the gap. A database administrator cannot invent a successor.

## Worked example · the only founder disappears

These thresholds are illustrative choices for a personal software factory. Morgan is the sole founder and current executive. Before launch he enrolls three independent continuity stewards, a separate publisher and two eligible acting managers in a fixed order. They accept their limited duties. Organization-owned backups and key custody are recoverable without Morgan. No steward is a candidate. An annual exercise verifies that the proposed handover works without his computer, private keys or model accounts.

1. **Inquiry.** A missed scheduled check-in creates a confidential case. Stewards try the agreed accessible channels and a designated contact. A missed check-in alone changes no permissions. A genuine security incident uses the separate protective suspension procedure.
2. **Temporary coverage.** After 14 days of evidenced response time following verified notice, two of three separately controlled stewards must independently verify distinct corroborating evidence of unavailability and sign the same acting order. A dispute goes to the independent reviewer named at formation. No timely agreement means no appointment.
3. **Limited authority.** The first eligible candidate reconfirms acceptance. The system suspends only the covered duties and appoints the caretaker for at most 30 days. They may keep approved services operating and assign maintenance within existing caps. They cannot amend K, replace stewards, publish new processes, release discretionary funds or appoint themselves permanently. Stewards receive no operational or custody rights.
4. **Resolution.** A verified return ends coverage with fresh grants. A confirmed death invokes a separate permanent succession clause requiring two independent confirmations and the named appointing body's approval of a qualified successor. If absence remains unresolved at expiry, acting power ends. The case escalates to the predesignated external authority. If that route is unavailable, affected duties pause and records stay protected.

The same continuity principle applies to a board. In the [example charter](../examples/constitution.json), two of three directors can replace management. If two directors depart, the remaining director cannot act alone. Require [certified quorum loss](constitution.md#certified-quorum-loss) before using the fallback. The members may use their separate fallback threshold solely to restore board quorum. Reconstitute the board, take a fresh roster snapshot and decide the executive appointment through the ordinary rule.

## Civilian government handover

In the [permit example](permit-trace.md), district officer Rowan transfers to another department. The personnel system submits the transfer notice. The district appointing official verifies it, confirms Casey's qualification and records Casey's acceptance. The permit definition stays pinned. At the effective instant Rowan loses district signing rights and a delegated document agent loses its grant. Casey signs with Casey's own credential. Rowan's new department must issue its own appointment.

| Work at cutoff | Expected result |
| --- | --- |
| Draft denial on an open permit | Retain the official draft. Casey checks the record and signs independently. A stale submission from Rowan fails. |
| Denial already issued and under appeal | Preserve Rowan's decision. The separate appeal officer retains the case and original deadline. |
| Fee refund sent with no provider response | Keep the amount reserved. Reconcile the provider reference before deciding whether another dispatch is safe. |
| Casey personally inspected a pending application | Route the disposition to another eligible officer. A change of title cannot satisfy independence. |
| No accepted successor at cutoff | End Rowan's powers on time. Route eligible duties to an approved acting officer, surface uncovered cases and escalate deadlines. |

Repeat the handover with a false absence report, a returning incumbent, a stale personnel feed, an offline worker and concurrent appointment attempts. Require at most one substantive holder per exclusive seat, at most one effective holder per exclusive duty and scope, no inherited credentials, independent appeals, preserved attribution and a visible explanation for every blocked obligation.

## Additional continuity checks

- Simulate planned leave and overdue work, then a shared identity outage during notice. Only preauthorized reassignment can keep the service moving. Confirm that the inquiry clock excludes outage time.
- Offer a beneficiary’s report twice through different forwarders. Require separate corroboration and independent decision authority. Attempt a challenge from outside the suspended login.
- Give a deputy district signing duty only. The principal keeps unrelated review rights. Reject overlapping acting orders. Race a disputed return against expiry and a delayed worker submission. Expire the deputy, keep the disputed duty paused and preserve prior receipts.
- Leave a former officer’s external signing mandate active beyond the confirmation deadline. Confirm the integration stays held, exposure remains visible and the named alternate receives the escalation.
