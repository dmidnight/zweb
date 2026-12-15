# Process designer

The local designer runs an embedded change case in the same evaluator used by the permit, release and purchase examples. An ordinary business case using the process-change example cannot publish. The designer must also verify the exact branch, baseline, procedure, assignments, approval and current release.

## Try a publication

1. In Process studio choose **New process**. Choose a unique ID, provide an objective and save the first revision. Invite real members with the roles used by the definition.
2. Edit the graph, explain the change and save. Register workload identities and delivery routes before publishing definitions that require them. Only a person may authorize an external effect.
3. Simulate and submit the revision. Check both positive and refusal scenarios. For stronger levels export the checker request, run the independently trusted checker and attach the result array.
4. An independent reviewer signs findings. A return requires an edit and fresh review. After acceptance, an independent publisher signs the exact packet and activates the process. Existing cases retain their pinned definitions.
5. Export the signed journal to verify the signatures and replay changes. A fork, rollback or change to the governing procedure must go through publication again.

### First-party approval

A sole founding owner who opted into self-management at creation can choose first-party review when drafting an internal record process. Its identifier starts with `notes-` followed by a lowercase letter. Only member actions by people with `note` evidence are allowed. The code rejects external effects, arbitrary triggers, extra evidence types, privileged roles, machine actors, unknown fields and independent-review requirements. This class supports correcting notes and has no automatic authority to affect other objects. Proposal classification is fixed when the first draft is created. The owner still reviews and signs with a passkey. Publication, case records and exports identify the first-party approval.

The graph and table share a definition. Fork any saved revision as a designer. To merge, select another branch of the same process, edit the combined definition, check the differences from both parents and explicitly confirm resolution. A merge inherits both controller sets. Saving a new revision invalidates previous reviews and approvals. Withdrawing freezes the branch and retains its history.

The assistant can preview an independent-review template entirely offline. The optional Ollama integration sends the definition and drafting instructions to the configured service. Both paths require applying a preview, saving an edit and progressing through the same gates. Suggestions never execute directly.

## Module API

- `compile(source)` validates the compact process/1 profile and returns a deterministic dependency order. A definition can contain at most 48 actions. Each action needs at least one evidence identifier.
- `initial(definitions)` creates the active catalog. Include the process-change example as the founding procedure.
- `apply(state, command, context)` mutates the designer slice inside a caller-owned transaction. Supply the authenticated actor, actor directory, deterministic hash, current authority policy digest, request ID and ISO time. Commit only after successful return.
- `design.draft` takes a unique draftId, process ID, optional name and verification level, plus a definition for a new process or an optional from object with draftId and version digest for a fork.
- Subsequent commands require draftId and the latest numeric revision. `design.save` takes definition and reason. `design.merge` also takes from and resolved=true. `design.withdraw` takes reason.
- `design.simulate` runs the current candidate. `design.review` records a note and a decision of accept or return. `design.approve` and `design.activate` each require the reviewed packet digest. A concurrent winner makes competing branches stale. Fork against the current release and repeat review.

## Assurance boundary

The shipped procedure has six adapters. The local drafting agent records each submitted revision digest. Compiler, runner and registry automation use matching system principals. Humans submit review and publication decisions. The live service requires an authenticated approval for each human decision and retains the actor assertion with the signed journal. The process-change procedure may tighten dependencies and independence while preserving required adapters, their evidence, roles and kinds. Unsupported gates fail closed.

Standard verification replays process/1 on disposable state with a fixed clock and generated text evidence, including refusal probes for missing evidence, missing roles, stale revisions, expired assignments, expired dependencies and controller conflicts. Where supported, it tries returns, denial, appeal and reopening on disposable copies. Evidence labels and simulated assignments do not establish the truth of any supplied document, actual service delivery or legal authority. This is a bounded sample of paths. Higher levels require independently signed checker results under the current receiver policy. Unsupported checker levels block submission. No external calls happen inside the reducer.
