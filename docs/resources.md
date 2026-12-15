# Treasury, resources and trusted observations

The core applies the reservation invariant below whenever an action consumes a limited resource. The optional **treasury** profile adds custody, account reconciliation and spending controls. A local work queue can enforce compute quotas without implementing payments. Where constitution K assigns powers to offices, a principal exercises a power through a current appointment within its scope. A successful resolution authorizes exactly the operation described in it. It does not confer general access to accounts, source data or signing keys.

## Separate powers

| Power | Permitted action |
| --- | --- |
| Designate sources | Approve a provider for named claims, purposes, populations and time intervals |
| Report | Supply a signed observation with supporting evidence |
| Allocate | Set resource ceilings and permissible uses within an approved envelope |
| Propose | Request an exact commitment against an allocation |
| Approve | Evaluate the evidence and authorize the specific commitment |
| Execute | Release a previously authorized operation through an enrolled custodian |
| Reconcile | Compare external records to approved commitments and record discrepancies |

Evaluate conflicts across appointments, delegation chains, beneficial recipients and controlling principals. Reject self-certification by a source selector, approval by a beneficiary or sole proposer, and reconciliation solely by the executor. Distinct agent identities under one controller cannot satisfy independence. Require an eligible substitute or hold the action. Neither a provider report nor a favorable tally alone can trigger an unconstrained transfer.

## Core reservation invariant

For each allocation, period and unit independently, require

    issued = available + held + net consumed + retired

All quantities are nonnegative. Use exact integers. Admit a reservation only by atomically moving its bounded maximum from available to held in every applicable limit. Those nested limits constrain the same operation. Never sum them as distinct assets. A fill moves held to consumed, including actual fees. Never release a hold on lease expiry alone if delivery is uncertain. A confirmed unused remainder moves to available in an open period or retired in a closed period.

At period close move free capacity to retired. Keep unsettled holds against the original period and subtract unresolved exposure once from the shared backing capacity before funding a new period. A confirmed refund moves consumed to retired. Reusing refunded capacity requires a new approved allocation against reconciled backing. A refund never reopens the old dispatch authorization.

## Treasury resource accounts

Register each account with its owner, resource kind, unit, custodian or scheduler, authoritative balance source, refresh bound, restrictions, renewal window and reconciliation method. Distinguish owned assets from provider allowances and scheduled capacity. Record cash in integer minor units, digital assets in native base units, compute in device-seconds, storage in byte-hours and review availability in time slots. Reserve human time only within declared availability. A slot reservation cannot authorize an approval.

Bind a request to its purpose, resource, source account, destination, maximum quantity including fees, window, evidence, approving rule, K digest, appointment references and authority epochs. Check available capacity and all nested [budget ceilings](agents.md#placement-and-cost-control) in one transaction. Deduct unsettled commitments once. Reject overlapping exclusive bookings and stale balances. Aggregate related requests against cumulative limits to prevent splitting. Changing the recipient, scope or maximum requires a new decision.

Reserve before dispatch. Renew authority checks at dispatch. Reconcile partial fills, fees, refunds and expired reservations against external receipts using the [effect protocol](architecture.md#effect-discipline). Release unused capacity only when remaining exposure is known. Carry ambiguous exposure across period boundaries. Preserve adjustments as linked entries. Freeze affected accounts on unexplained discrepancies.

The custodian owns external balances. The realm owns approvals and the allocation journal. Adapters deliver evidence only. Record immutable paired postings with operation ID, unit, period, quantity, reason, effective time, admission time and provider receipt. Deduplicate by realm, provider, account and receipt ID. An exact retry returns the existing result. A conflicting body freezes the account. Park a refund until its referenced fill arrives, cap cumulative refunds at the original fill and flag unresolved dependencies for independent reconciliation. Keep the raw provider claim even if it exceeds a hold. Block new spending, record the variance and require an authorized adjustment before resuming.

Adjustments and reversals cite the original entry and never edit history. Match journal entries against independently obtained statements at a declared cutoff. Exclude movements already reflected in a statement when calculating outstanding exposure. Declare conversion rates, precision, expiry and rounding before authorization. Round maximum exposure up to the smallest supported unit, post actual rounded quantities per unit and account explicitly for residuals. Never net unlike units.

## Oracles

An oracle is an approved source of an external observation. Its versioned mandate specifies schema, subject scope, units, validity, freshness, required corroboration, independence and conflict policy. Bind each observation to the source key, mandate version, subject, value, observation time, expiry, sequence and evidence digest. Verify origin, scope and freshness at admission and decision time. Reject replay and quarantine conflicting values at the same sequence.

Use only predeclared aggregation rules. Count independently controlled sources with distinct required upstream evidence. If required data is missing, stale or disputed, withhold the dependent decision and route the discrepancy to a reviewer. Preserve corrections and apply [dependency invalidation](model.md) to affected conclusions. Confirmed external actions require explicit reconciliation. An HR record may report an appointment ending. The authorized succession process decides what powers cease. An absence signal alone cannot establish incapacity.

## Custody and succession

Before enabling dispatch, register each external control's named owner, independent emergency contact, revocation method, maximum confirmation interval, alternate freeze route and required evidence of removal. Include direct logins and standing mandates outside the platform. At cutover start a deadline per control and display residual exposure until an independent reconciliation confirms removal. On timeout escalate to the alternate custodian, request an external freeze and keep local dispatch blocked. Record an incident if the provider cannot enforce the cutoff. A successful local roster change cannot close that incident.

An organization can operate entirely off chain. A bank mandate, provider quota or blockchain contract may enforce different limits from K. Require both local authorization and external custody controls. For chain operations bind the network, contract, asset, encoded operation, recipient, fee bound, nonce and required finality. A submitted transaction remains pending until independently confirmed. Reopen reconciliation if a chain reorganization displaces it. Keep private evidence off public networks.

When an appointment ends or leadership changes, fence outstanding instructions relying on the old authority epoch. Recheck unaffected office mandates separately. Suspend affected dispatch until outstanding commitments are reviewed, external signers and provider permissions are reconciled, and any replacement appointment is verified. Never transfer a former holder's private credentials. If an external signer remains active, show that exposure explicitly. Local revocation cannot withdraw a transmitted instruction. Preserve settled entries and reconcile uncertain ones before issuing replacements.

## Conformance

- Replace an executive between approval and dispatch. Reject the stale instruction. Keep the reservation until cancellation or newly authorized disposition.
- Present two reports backed by the same prohibited source. Hold payment despite two valid signatures.
- Exhaust a shared GPU allocation through concurrent requests. Admit only work inside the ceiling while leaving unrelated funds available.
- Remove a custodian after submission and replay the receipt. Reconcile one operation without repeating the transfer.
- Simulate a departed officer retaining direct provider access beyond the confirmation deadline. Verify escalation, visible residual exposure and a blocked local queue.
- Run the [allocation vectors](../tools/ledger.test.ts) for partial settlement, out-of-order refund, replay and period close. Independently compare the provider statement with actual charges and pending commitments.
