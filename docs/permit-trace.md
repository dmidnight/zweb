# Worked acceptance trace · a corrected permit

This synthetic case defines expected full-product behavior. The [compact fixture](../examples/permit.json) exercises the dependency backbone. Appeal, locking, signatures, effects and recovery below are requirements for the real implementation.

## Published package

The clerk publishes permit version 7 under an independently approved lock L7. The sections are applicant contact, drawing and fee. Contact is readable only by the applicant and enrolled case staff. A drawing is visible to the assigned examiner and decision officer. The payment service can read a fee reference and amount only. The public status view reveals no applicant identifier, attachment or free text.

| Action | Authority | Evidence and read set | Result |
| --- | --- | --- | --- |
| Submit or replace drawing | Person bound to this case as applicant, within the edit window | Signed intent and drawing commitment | Establish submitted. Invalidate inspections relying on a replaced drawing |
| Confirm fee | Enrolled billing workload with the correct case reference | Verified receipt for the case, fee schedule and due amount | Establish paid. No dependency on drawing |
| Inspect | Person assigned examiner for the verified district, distinct from applicant | Exact current drawing, signed report and result | Establish examined or return for correction |
| Decide | Assigned officer independent of applicant and examiner | Current examination, required fee, reason, selected outcome and origin proof | Grant or deny. Close editing and request a notice |
| Appeal | Applicant within the configured appeal window | Prior decision, reasons and permitted new evidence | Create linked appeal. Apply the package's stay rule |
| Resolve appeal | Different authorized officer outside the original review chain | Original decision, appeal record, findings and independent proof | Affirm or reopen. Reopening enables a limited correction and records supersession |

A case opening binds the applicant through authenticated enrollment. District derives from a verified case relationship. No request may select a different eligibility scope through an input field. The fee here is fixed per case. A rule charging by revised floor area would need a different dependency set.

## Replay expectations

Letters identify streams. Numbers identify committed revisions. Each row also links to the preceding revision of its own stream. Production references use digests.

| Event | What happened | What may happen next |
| --- | --- | --- |
| P1 | Open permit under L7 | Submit or confirm fee |
| P2 | Applicant submits drawing D1 | Inspect D1 |
| P3 | Billing service confirms receipt R | Payment stays current while the drawing changes |
| P4 | Examiner records concerns about D1, citing P2 | Decide using P4 and P3 |
| P5 | Officer denies with an explanation and signed intent | Deliver notice N1 and allow appeal. No ordinary edit |
| P6 | Dispatcher reconciles delivery of N1 | Keep the delivery receipt even if P5 is superseded |
| A1 | Applicant opens appeal referencing P5 | Assign independent officer and apply stay |
| A2 | Independent officer sustains appeal | Request controlled reopening |
| P7 | Authority accepts reopening citing A2 and P5 | P5 is superseded. Reopen the drawing section only |
| P8 | Applicant supplies D2 | Invalidate P4. P3 and N1 remain. No decision until new examination |
| P9 | Examiner reviews D2 | Decide using P9 and P3 |
| P10 | Officer approves D2 with fresh proof | Issue corrective notice N2 referencing the prior decision |
| P11 | Provider confirms N2 | Show the current decision plus both notices, the appeal and its resolution |

A signed intent prepared against P7 and submitted after P8 returns a revision conflict. A fresh request using P4 remains ineligible. Neither attempt consumes a permit revision. If the payment service resends its original request after P8 it receives its original receipt subject to read access. No second payment is created.

If P7 and A2 lie in different realms, send a signed decision through the exchange. The receiving realm verifies and accepts it locally before P7. Foreign events cannot occupy positions in the local journal.

## Independent review

A complete export proves which drawing was relied upon, who could act at that instant, how the fee was established, why the original outcome changed and which notices actually left the system. An export omitting the appeal officer's assignment cannot establish full authority even if all event signatures verify. A reviewer receiving a redacted drawing may check its commitment and chain while reporting that substantive inspection correctness was outside the disclosed evidence.

The same trace applies to a changed software artifact or a corrected supplier quote by replacing the object definition, actors and checks. A confirmed delivery remains a historical fact even when its business basis is withdrawn.
