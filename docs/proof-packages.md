# Proof-carrying processes

A publisher must be able to answer three questions before signing. Which properties did the institution require? What precisely was checked? Is that the behavior the authority will execute? Every process revision carries a verification manifest. The level determines the required evidence. Only successfully checked theorems justify formal claims.

## Who sets the bar

The current constitution K and procedure G bind a catalog of versioned obligations to process families, impacted capabilities and change classes. Combine the realm floor, K, G, protected predecessor rules and applicable receiving policy by taking the highest required level and the union of required properties. Apply restrictions on assumptions, verifiers and toolchains by intersection. Empty intersections and unknown impacts block publication. The candidate can request stronger checks. It cannot define the rules for its own adoption. Founding uses the independently enrolled formation mandate as the predecessor.

These levels are cumulative. They describe technical evidence separately from controller independence, human signatures, historical authority and deployment durability. The self-managed exception never waives required checks.

| Minimum level | Additional evidence for the exact subject |
| --- | --- |
| standard | Validate source and schemas, regenerate the locked artifacts and run mandatory positive and negative vectors. Compare the executable with the reference interpreter on the vectors. |
| enhanced | Compare baseline and candidate in isolated simulation. Check declared constraints with a solver. Demonstrate satisfiable premises and positive witnesses. Preserve scenarios, bounds, counterexamples and tool results. |
| high | Explore the required finite concurrent model under published bounds, including correction, failure and recovery. Require a signed assessment by an independent technical reviewer. State unexplored cases and fairness assumptions. |
| formal | Require independently kernel-checked proofs of every mandatory formal proposition and of semantic preservation for the actual execution target. Keep the lower-level evidence. |

Standard is the core floor. Additional levels require the corresponding [capability](profiles.md). A proposed workflow with an unmodeled external decision cannot claim a theorem about that decision. Model external inputs as arbitrary values constrained only by explicitly accepted contracts. Withhold the requested level when a mandatory property cannot be established.

## One executable meaning

Compile the single [typed source](model.md) into **process-ir/1**, a closed intermediate representation. Its canonical JSON contains the versioned type and operation table, state slots, stable object and action IDs, input schemas, trigger and priority tables, typed guard expressions, authority and independence predicates, evidence requirements, dependency reads, writes, invalidation rules, effect intents and bounds. Resolve imports by digest. Preserve source-to-article mappings. Sort unordered collections by stable ASCII ID and preserve ordered operations. Reject unresolved or dynamic operations. Generate the graph, human-readable tables, evaluator target and proof statements from that same representation.

The meaning is the [portable decision function](semantics.md). Given a covered pre-state, command, evidence and clock, compare verdict, reason IDs, selected support, state delta, invalidations and ordered effects. Compare normalized results before signatures, physical storage or transmission. The verifier reconstructs the IR from signed source with an approved translator and checks the reviewed interpretation. List any trusted translation or decoding step explicitly.

For formal assurance require a checked refinement from the reviewed source semantics through IR to the actual target. Either prove the compiler correct for the supported subset and reproduce the target from its pinned build, or check a translation certificate for this particular target. An interpreter must bind the exact interpreter build and its proven evaluation semantics. State the trusted boundary for decoding, extraction, runtime and hardware. A theorem about an abstract IR alone cannot certify a different Rust binary or generated policy. Fail closed if the binding cannot be checked. A different target requires a new package even when its tests pass.

## Obligations and evidence

For each required property derive a stable ID, quantified statement, applicable subjects, assumption set, method, bounds and acceptance criteria from the governing catalog. An obligation may require multiple methods through distinct IDs. Generate a positive execution witness for each protected capability so a system that denies every action cannot pass on safety alone. Reject contradictory assumptions, empty required populations and hidden exclusions. Carry every required negative result through review.

| Example obligation | Required interpretation |
| --- | --- |
| Delegation | Every permitted descendant action fits all applicable ancestor scopes, intervals and limits. |
| Approval preservation | No reachable transition removes a mandatory reviewer or bypasses the predecessor's adoption rules. |
| Conservation | Each declared unit balances through reservations, settlement, adjustments and reversals. |
| Exclusive duty | At most one effective holder per exclusive duty, scope and instant, including acting coverage and return. |
| Succession | A qualified replacement remains reachable under each specified loss scenario. Distinguish existence of a path from eventual progress under stated fairness assumptions. |
| Compilation | For every admitted input the target preserves the declared observable decision semantics, including denial and unknown. |

For example, an agent parallelizes two permit inspections. The protected requirement is that both current findings must support issuance. Two passing simulations are useful evidence. A trace issuing after only one inspection refutes the requirement. A proof about two Boolean flags is insufficient if the generated rules can reuse a superseded finding. Include corrections in the transition relation and check the target binding.

## Package and signature order

Use the [manifest schema](../contracts/verification-manifest.schema.json) and [protocol digest rules](protocol.md). Every digest resolves to immutable content. File names are presentation hints. Reject ambiguous paths, duplicate entries, unlisted executable material, missing dependencies and digest mismatches. Protect sensitive inputs under the normal disclosure rules.

1. Freeze the change case and derive the governing requirements. Compute the subject digest over the manifest's subject object with domain verification-subject/1. It binds source, IR, dependency lock, compiler, execution target, semantics, policy context and assumptions. The policy context includes K, G, baseline, change scope, active catalog and minimum requirements. None of these objects embeds the manifest or its signatures.
2. Each obligation binds a statement digest and an evidence digest. Each evidence bundle names the subject digest, obligation ID, statement, method, toolchain, inputs, declared bounds and result artifacts. Include the proof term and its complete dependency closure for a theorem. Use immutable references to the scenarios and reports for other methods. Deny unknown methods or unsupported required formats.
3. Hash the manifest under verification-manifest/1. Reconstruct the required set independently and check equality of IDs, statements, methods and bound inputs. The schema checks shape only. A complete manifest with fabricated conclusions earns no assurance.
4. The issuer-side verifier signs a separate report over manifest digest, verifier build, approved trust policy, per-obligation results, accepted assumptions, limits, verified level, issue time and validity interval. The independent reviewer where required signs this report's digest. No report contains the later publication signature. Keep the ballot proposition bound to the manifest before voting.
5. Bind manifest, report and required reviewer receipts in [publication/4](process-governance.md). The human signs last. For genesis bind the same materials for K1 and G1 in the founding packet. For paired changes bind each target plus joint obligations. Signatures and activation receipts are detached from the content they attest. Export the complete closure, preserving the originals.

## Checking and enforcement

An author or agent may propose proofs. The accepting authority chooses its own verifier and independently enrolled roots. Run verification outside the request path and outside the author's control, locally or in an isolated service. Use read-only inputs, pinned dependencies, no network or production credentials and bounded execution. Never execute a checker supplied by a package. For Lean 4 verify the exact elaborated proposition against the regenerated statement with a pinned kernel and allowlisted dependencies and axioms. Reject unfinished proofs, unapproved axioms and untrusted native shortcuts. Record the trusted computing base. Other proof systems need explicit receiver approval and equivalent bindings.

Report each requirement as satisfied, refuted, unknown or unsupported. Record bounded evidence with its limits rather than claiming universal proof. Any required result other than satisfied blocks signing and activation. Timeouts, missing material, checker disagreement and stale trust yield no approval. A waiver cannot promote evidence to a higher level. Changing requirements uses the existing governed amendment procedure.

At activation compare the current policy, subject, report, expiry, signer authority and loaded target digest inside the guarded transaction. At use enforce the approved target and assumption monitors. Cache checks only by manifest, verifier, trust policy and validity interval. Suspend affected execution on mismatched targets, expired dependencies or withdrawn trust. Rechecking unchanged bytes can issue a fresh detached operational attestation under the same approved terms. Changed content, requirements or assumptions require renewed review and signature. Preserve earlier receipts for historical interpretation. A receiving realm rechecks with its own policy and records its own acceptance. An incomplete archive can be inspected without activation.

A proof cannot establish a human's intent, the truth of an external report, a medical finding or an operator's honesty. Those remain explicit trust and evidence questions. See [verification limits](verification.md) for the current tooling and its scope.
