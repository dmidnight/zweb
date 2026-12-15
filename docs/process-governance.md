# Changing a process is a process

The process designer works through an ordinary governed object called a **change case**. The case has its own assignments, actions, deadlines, evidence, outcomes, history and appeal path. A designer can inspect and revise the process that governs these cases using the same designer. The compiler and chat assistant have no separate route to publish.

## Which rules apply?

At [formation](constitution.md), the founders ratify constitution K and the initial change process. K determines the required decision makers and limits. The change case enforces both K and the published procedure. Call its current release G. A case opened under G targets a process family with active release B, or an empty slot for first publication. It proposes candidate C. Record all three identities separately. The command lock is G. B and C are evidence in the case. When changing the procedure, B equals G. For a constitutional amendment B equals K. For a paired change B and C each contain the ordered constitution and procedure locks. An amendment may require additional bodies and delays. Supersession of K has the same stale-case consequences as supersession of G.

**Current K and G govern the entire decision, including a proposed replacement for G.** The proposed rules can be simulated but cannot authorize their own adoption. Activation of a successor to G takes effect only after the transaction governed by G commits. Pending cases under a superseded G retain their histories but cannot publish. Start a linked case under the new rules, carrying forward drafts and requiring fresh validation, review and signature.

The kernel enforces a small publication boundary across every definition, including imports, rollbacks and amendments to governance. Require a human signature over the exact proposal, current authority, unambiguous lineage and atomic activation. Apply independent review and publication by default. Only the pre-existing [self-managed exception](profiles.md#assurance-policy) allows the owner to review and sign the same low-risk internal revision. It never applies to K, G or an amendment of this boundary. Reject a candidate that removes this boundary, grants a draft live privileges or makes future human amendment unreachable. A process can add controls but cannot weaken these invariants. Replacing the kernel itself is a separate realm software trust decision. If custodians lose access, freeze changes and use separately governed identity recovery. Never reopen bootstrap or let an administrator set a release by hand.

## From a conversation to a decision

| Action | Eligible participant and required result |
| --- | --- |
| Open | A person or delegated analyst records the objective, scope, target, observed problem, constraints, metric, countermetric and review date. The authority reads the active locks. |
| Revise | A human designer or scoped drafting agent submits a typed patch against an exact parent. Preserve the instruction or permitted summary, rationale, assumptions, affected rules and authorship. Request clarification when requirements conflict. |
| Compare | A system compiles the candidate and displays changes to permissions, evidence, data exposure, duties, effects, deadlines, open cases and cost. A failed compile gives source diagnostics. |
| Simulate | An isolated runner compares baseline and candidate under identical scenarios. Record results, failures and unresolved uncertainty. No external effects or production grants. |
| Verify | Derive the [required obligations](proof-packages.md) from the predecessor rules. Independently check the candidate package and exact execution target. Preserve counterexamples and block unmet requirements. |
| Review | A reviewer meeting the required assurance level checks policy, coverage and risks. A reasoned request for changes reopens drafting. Record dissent and require resolution before approval. A rejection or withdrawal closes this case without changing the active process. |
| Approve | A currently assigned human publisher reviews the packet and signs using an independent origin proof. Neither the author nor a controller of a drafting agent can sign as the independent publisher. A chat response cannot be a signature. |
| Activate | The authority executes the governed activation action, immediately or at the signed effective time. A service can carry out a signed decision but cannot make one. |
| Observe | Compare post-activation observations with predictions and guardrails over the agreed window. A violation opens a finding and may propose a successor. No automatic rewriting of policy. |

Each persisted edit creates an immutable revision with parent digest, stable branch ID, author, grant where applicable, input and output digests and a typed diff. Store sensitive conversation material under the case retention policy. A branch can fork any revision. A merge identifies both parents and requires explicit resolution of overlapping changes. Use optimistic head checks. Never overwrite another author's draft. Preserve abandoned branches with their rationale. Authors can resume from the case without the original model session.

Record the active candidate selection as a case event. Changing selection, merging, editing the candidate or returning it for changes invalidates downstream conclusions and cancels pending activation. Preserve previous signatures as historical evidence. A new evaluation packet requires a fresh signature even for byte-identical executable code. Unselected draft work cannot alter the reviewed candidate. After activation, new changes require a new case.

## Comparing proposed behavior

Require positive, denial, conflict, appeal, correction, expired authority and failing dependency scenarios where applicable. Governance amendments must also demonstrate a subsequent valid human-led amendment and rejection of self-authorization. Test changed and unchanged paths. Compare the exact baseline with the candidate using pinned dependency versions, deterministic clock, fixtures and recorded model responses. Distinguish measured differences from predictions.

Historical replay requires separately authorized, minimized case snapshots. Use information available at each simulated decision time. Mark missing observations and unobserved branches unknown. Record selection bias, cohort size, assumptions, missing results, runner digest and scenario inputs. Never infer time savings from an unobserved human response without stating the assumption. A failed mandatory check blocks approval. Agent optimization proposals cite observed performance and stay inside their own analysis grants and budgets.

## Signed packet and activation

Use the [command and origin-proof contract](protocol.md) for every disposition. The displayed decision digest covers a canonical publication/4 packet containing the verification manifest digest, required level, signed verifier report digest, required technical review receipts, assurance policy, derived risk, controller bindings, classification evidence, realm, organization ID, K digest, required ballot receipts and roster snapshots, authority epochs, change case ID, frozen review revision, target family, G, B, selected source revision, compiled lock C, semantic diff, compiler and dependency digests, simulation and independent review digests, resolved objections, purpose, effective time, expiry and impact on existing cases. Sign the packet digest through the approval intent with the required human credential. Preserve the original proof and the verified scope of authority. A signature covers one target and one case only. An explicitly paired constitutional and procedural amendment is one indivisible target. Legacy publication/1 through publication/3 remain historical evidence under their original rules. No automatic promotion to a new level. Re-publication, rollback and migration require a fresh check.

Activation checks the approved manifest, report validity, loaded target and live requirements. It locks the case, current governance and target heads, authority dependencies and release slot in the [kernel transaction](architecture.md). Re-evaluate live revocation, separation, evidence freshness, packet, effective interval and current selection. Require current K, G and B plus the required office epochs and electorate snapshots to match. Verify mandatory collective approvals before checking human publication authority, the applicable independence rule and the full impact classification again. Never silently lower assurance. A concurrent winner makes the loser stale. If authorization lapses, block activation and require fresh approval. If the base changes, rebase into a linked case and rerun the comparison. A retry after success returns the original receipt.

Atomically append the activation event, record the release history and switch the active pointer for new objects. When target and governance are the same family, switch that single pointer once. Openings racing activation must observe one complete lock. Only post-commit notifications use the outbox. Existing business objects keep their locks unless explicitly migrated. Restore earlier behavior through a newly signed successor. An emergency stop can pause work but cannot publish a replacement.

An offline export includes the preceding constitutional and governance lineages back to the trusted genesis, packet, proof, approvals, activation receipt and relevant prior heads. A verifier checks each change using the predecessor's rules. Report incomplete authority if the predecessor or its applicable assignment evidence is missing.

## Worked amendment

An analyst proposes parallel permit reviews. A process owner asks the drafting agent to keep fee confirmation sequential. Branch A would allow both checks to start immediately. Branch B preserves the fee gate. Simulation identifies a path in A that bypasses the required order. The reviewer returns A and records why B passes. An independent officer signs B. A revised fee rule arriving before activation makes B stale, even if its forecast looks better.

Now the designers propose that changes touching fees must also pass a finance review. They open a change case targeting G itself. G authorizes the new release G2. The new review rule cannot supply missing approval for G2. The next fee amendment must satisfy G2. An old fee proposal still awaiting activation must be reconsidered under G2.

Any change to the subject, obligations or evidence invalidates the pending report, linked approvals and ballot. A new report for pending publication requires fresh human approval.

The [compact example](../examples/process-change.json) exercises one successful branch and its dependencies. Branches, historical comparison, proof verification and atomic publication are full-system requirements.
