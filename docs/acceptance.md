# Whole-system acceptance contract

The complete reference product satisfies every row under its stated [profiles](profiles.md). A scoped implementation must pass every applicable core and enabled-profile check. Record unsupported capabilities and reject packages requiring them. Missing evidence cannot count as a pass.

Core gates are A01–A03, A05–A07, A12–A17, A19–A20, A22–A24 and A26–A28 for all applicable actions. Exercise profile-specific clauses only where enabled. The reference console owns A10. Agents add A04 and A11, federation adds A08, high availability adds A09, collective decisions add A18 and the quorum cases, treasury adds A21 and adoption adds A25. Run every profile's own checks too. Tests run on synthetic data. Save the build digest, deployment manifest, input vectors, actor bindings, expected and actual outcomes, event heads, redacted logs and standalone verifier report. An independent team must reproduce the outcome without access to the original model conversations.

## The decisive test

For the full reference product install an identical authority image into three empty realms. Import only signed definition packages, approved generic capabilities, policy, identities and sample data. No domain switch in the kernel, no realm-specific database migration and no bespoke workflow screen are allowed. A domain-specific calculator or external connector is allowed only behind the public capability contract. Repeat at least one case from authoring through verified export with all model providers disabled.

| Case | Required journey | Failure and correction |
| --- | --- | --- |
| [Software release](../examples/release.json) | A maintainer sets a defect objective and cost ceiling. A local worker builds a candidate. An independent runner tests the digest. A separate reviewer inspects it. The owner confirms the exact release. A deployment adapter reconciles the receipt. Measure defect recurrence. | Change a byte after approval. Block unsent deployment. Invalidate test, review and approval. If already shipped, open corrective work. A worker losing its lease cannot publish. |
| [Civilian permit](../examples/permit.json) | A person submits evidence. A separately authorized examiner inspects it. Payment is recorded independently. An officer signs a decision. A notice is delivered. A different officer considers a timely appeal while disconnected from the Internet. | Return for amendment and preserve payment. Reject a revoked examiner. Keep an original denial, appeal stay, superseding decision and both notices independently understandable. |
| [Company purchase](../examples/purchase.json) | A buyer records a quote. An analyst predicts lifetime cost. A financial system checks the ledger. An independent director approves a bounded order. An auditor compares maintenance outcomes with the original prediction. | A changed quote invalidates forecast and reconciliation. A supplier timeout cannot produce a second order. An authorized analyst sees approved aggregates without access to resident records. |

The JSON vectors exercise only the positive action graph and selected negative conditions. The full journeys above require additional outcomes, linked objects, policy and external adapters.

## Cross-cutting release gates

| ID | Exercise | Pass condition |
| --- | --- | --- |
| A01 | Compile the same package twice with different file ordering and locale. Submit a cyclic trigger, unbound scope and unknown signing rule. | Identical valid digest. Each invalid package fails with source location. Existing objects remain pinned after publication. |
| A02 | Race 100 distinct commands at one revision and retry the winner 100 times. Reuse its ID with changed bytes. | One winning revision, stable receipt, one effect intent and conflict on mismatch. No orphan reservations. |
| A03 | Revoke a delegated ancestor between offer, lease, commit and dispatch. Change the assignment scope. | Each subsequent authority check blocks. In-flight uncertain work is reconciled. Prior accepted facts remain visible. |
| A04 | Pause a mission, lose a worker, exhaust a provider quota and restart dispatch. | All [agent probes](agents.md) pass. Multiple machines cannot overspend shared budgets or bypass independent review. |
| A05 | Edit one section with a dependent decision on another object while its views lag. | No stale decision can advance. Replay matches live results including alternate outcomes, timers, unrelated milestones and prior invalidations. |
| A06 | Delete, reorder or replace events, omit a dependency, substitute a proof and present a valid old prefix. | Offline verifier distinguishes corruption, missing coverage and freshness. A contradictory witnessed head freezes writes. Verify a valid export on a clean machine. |
| A07 | Rebuild after key rotation and payload expiry. Apply a hold to a second artifact. Search using an unauthorized role. | Historical signatures remain evaluable. Expired content stays unavailable after restore. Held content survives. No titles, counts, embeddings or prompts reveal forbidden facts. |
| A08 | Exchange over HTTPS and replace a transport DID. Only the Enbox profile must also repeat over the mailbox and disable it. | The applicable [federation tests](federation.md) pass. One decision, no repeated charge, independent verification without a wallet provider. |
| A09 | Simulate witness outage, signing failure, unavailable policies, regional loss and a partition. | Verify [writer fencing and receipt continuity](operations.md#recovery-and-releases). Dispatch stops where assurance fails. Demonstrate recovery from separate custodians and storage. |
| A10 | Complete design, participation, appeal, investigation and export by keyboard. Switch realms under concurrent updates. | All [interaction tests](experience.md) pass with no stale cross-realm information. |
| A11 | Present contradictory reports from the same controlling operator under different agent names. Supply false instructions in a document. | Preserve disagreement, fail independence, refuse unauthorized tools, and escalate without treating a model assertion as evidence. |
| A12 | Upgrade a live definition with outstanding reservations and a partially processed batch. Roll over signing suites. | Preview and approve mappings, reconcile each row, preserve prior verification and reject silent downgrades. |
| A13 | Have a separate team model an unfamiliar fourth process from published contracts alone. | They publish, execute, correct and verify it on the unchanged image. Record every undocumented assumption as a blocking specification defect. |
| A14 | [Change a process](process-governance.md) through conversation, branch, compare, request edits and sign. Substitute a dependency or switch candidates before activation. | Reconstruct all versions. Only the exact reviewed packet can activate. Agents and revoked signers cannot publish. A controller cannot count as independent. |
| A15 | Change the change process under G. Simulate a self-authorizing proposal, then activate a valid G2 with a second case still pending under G. | Refuse self-authorization. Verify G2 from G and the trusted genesis. Block the pending publication until reconsidered under G2. Existing business objects remain pinned. |
| A16 | Race two signed revisions of the same family. Replay the winning receipt. Retry the prior release as a rollback. | One atomic switch. The competing case requires rebasing. Rollback requires a fresh signed successor. Historical simulation causes zero live effects. Measured results cannot rewrite the published rules. |
| A17 | Found a realm with three parties. Change an appendix, withdraw consent, retry genesis and remove the original operator. | Exact current consent only, one genesis and recoverable records without the operator. |
| A18 | Replace a leadership slate, amend K and G together and dispute an electorate. | Apply predecessor thresholds, independent publication and delay. No self-authorization, partial slate, pooled chamber weight or retroactive privilege. |
| A19 | Run every [succession scenario](succession.md), including loss of ordinary quorum and all fallback authorities. | No missing actor signature needed for authorized replacement. Freeze affected powers if no route survives. Preserve unaffected duties and signed history. |
| A20 | Transfer a government officer mid-case, restore a backup and reconnect an offline client with old authority. | Old epochs cannot act. Successor signs independently. No reinstatement by replay. Access logs disclose no private cause to ordinary operators. |
| A21 | Run the [resource checks](resources.md) under a disputed observation and custodian turnover. | No unapproved spending, duplicate transfers or presumed external revocation. |

## Wallet independence

For the reference product, apply the [DID wallet contract](did-wallet.md) to A03, A06, A07 and A22. The identity and independence reviews require the following exercise.

1. Start with a clean client and no network. Create a DID, verify its inception and reopen it after restarting the client. Confirm that no provider account, hosted identity or blockchain transaction is required.
2. Use two independently managed DWNs with distinct keys. Store an encrypted file and retain a second verified copy. Resolve the public DID through an unrelated discovery peer. Only a current controller-authorized service descriptor may select a destination. Repeat privately without publishing the DID or the private provider list.
3. Shut down the original application host and first DWN. Keep them unreachable for the remaining steps. Use a locally installed client to pair a phone by QR with explicit approval. The phone uses a separately installed client, its own passkey and independent signing and encryption keys. No shared cookie, account database, controller secret or original relying party may be necessary.
4. Take the first device offline. Restart the phone and rediscover the surviving DWN. Verify the original bytes and receipts, perform a new authorized write and read it back. Exercise replacement with a new provider and verify the same DID and permitted scope. Removing all replicas must produce an honest availability failure.
5. Reject replayed invitations, substituted device keys, forged or stale service descriptors, an arbitrary DHT advertiser and out-of-scope requests. Reconnect a revoked device with a pre-revocation backup. Confirm denial after providers learn the revocation, including after a restart. Block actions requiring fresh authority while coverage is unavailable. Previously disclosed plaintext and keys may survive removal.

## Additional required exercises

| ID | Exercise | Pass condition |
| --- | --- | --- |
| A22 | Show an appointment at 10 and a purported approval at 20. Hide a revocation at 15. Restore a backup predating removal and dispatch. | No affirmative proof without complete coverage. Reject when the revocation is present. A restored system cannot resume stale grants or resend uncertain effects. |
| A23 | Replay two concurrent workers in both orders. Change their candidate between results. Race expiration and alternate branches. | Unrelated completions survive. No mixed versions. Two independent evaluators agree on result, reasons, dependencies and event content for identical ordered inputs. |
| A24 | Simulate a shared login outage, approved leave, contested partial coverage, false death report and board boycott. | Neither silence nor refusal grants power. At most one authorized signer per exclusive duty, including on return. Previously approved backups keep service within scope. |
| A25 | Execute [adoption and exit](adoption.md) with a customer-supplied synthetic history, missing proof and open liabilities. | Preserve uncertainty, deadlines and reservations. Resume with one writer on another implementation without the original operator. |
| A26 | Use one controller to draft and sign. Repeat with indirect external effects, a change to G and unknown scope. | Only expressly self-managed low-risk internal publication may proceed with visible first-party assurance. All other paths require independent authorization. |
| A27 | Drop or tamper with a required input and rebuild after retention expiry. Compare evidence findings and operational state. | No replayed secret, fabricated approval or silent downgrade. Missing required authority is reported. Replay retains permitted operational facts only. |

## Publication assurance gates

| ID | Exercise | Pass condition |
| --- | --- | --- |
| A28 | All levels. Swap the source, executable, manifest, checker policy or rendered human decision after approval. Lower the floor in the candidate. | Reject substitution and self-authorization. Reproduce prior receipts under their original policy. Reject unsupported activation even if the archive opens. |
| A29 | Enhanced and above. Supply contradictory assumptions, a vacuous success and a timeout. | Identify unsatisfiable premises or missing positive witnesses. Unknown cannot satisfy a required check. |
| A30 | High and above. Omit a required interleaving and submit an author-controlled review. | Reject inadequate exploration or independence. Show actual bounds and counterexamples. |
| A31 | Formal. Check a valid package in an isolated receiver. Substitute a weaker theorem, add an unapproved axiom, remove the translation proof or deploy a different evaluator. | Recheck the valid proof against receiver-generated statements. Reject each mutation. Show the trusted boundary and unproved external assumptions. |
| A32 | All levels. Import a package, revoke checker trust and attempt dispatch with a cached result. | The receiver applies local requirements, suspends affected execution and preserves historical reports. An original report alone grants no authority. |

A32 applies to every deployment at its supported levels. The complete product must demonstrate all rows. The [manifest fixtures](../tools/manifest.test.ts) exercise only structural binding. They cannot establish theorem validity or runtime equivalence.

No benchmark, jurisdictional approval, deployment accreditation or cryptographic audit is implied by this plan. Production use requires evidence appropriate to the deploying organization.
