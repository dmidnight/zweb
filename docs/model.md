# Process language and execution semantics

The unit of design is a governed object. The unit of change is an authorized action. The unit of accountability is a sealed event. A mission groups many objects and accountable owners around a measurable result. A person can open an object and see what is known, what remains disputed, who may do what next and why. That question must have an answer even after all models are switched off.

## Vocabulary and ownership

| Term | Invariant |
| --- | --- |
| Realm | One administrative and cryptographic authority. A legal organization may operate several isolated realms. No role spans realms implicitly. |
| Constitution K | The active organization-wide rules that constrain appointments, decisions, amendments and execution. See [formation](constitution.md). |
| Office | A continuing mandate with one or more seats. Operational work belongs to the institution. |
| Appointment | One principal’s time-bounded assignment to one seat. A new appointment has its own identity, authority epoch and acceptance. See [succession](succession.md). |
| Principal | Durable opaque reference to a person, agent or system. A model, job title, key, session and principal have separate lifetimes. |
| Wallet identity | A self-certifying DID with verifiable control history. A client retains it across device, application and provider changes. One person may use separate DIDs in different relationships. |
| Device authorization | A verifiable grant binding a device key and permitted actions to a DID under current control policy. Linking a device does not create a second independent principal or vote. |
| Service authorization | A controller-approved binding of a service purpose to a destination and trusted provider key. Discovery supplies candidates. A service authorization grants no rights to a caller. |
| Object | A stable ID, immutable definition lock, revision, classified sections, typed relationships and current milestones. Includes missions, policies, cases, work orders and decisions. |
| Assignment | A governed binding of a principal to a role under one rule version within realm, unit, object or case scope. |
| Grant | A revocable delegation, constrained by parent authority, purpose, operations, bounds and time. |
| Action | A named, typed request for a specific outcome. Eligibility derives from current facts, authority and evidence. |
| Milestone | A conclusion with a specific supporting event, dependency set and validity interval. Multiple conclusions can coexist. |
| Evidence | An immutable version of a protected artifact, observation, origin proof or independently signed assertion, with provenance and verification policy. |
| Effect | A request to change the outside world after an accepted action. Delivery, acknowledgment and business success are separate facts. |

The [DID wallet specification](did-wallet.md) defines portable proof of control. A realm verifies the proof, resolves the applicable binding to a principal, then evaluates that principal's current authority. A realm session may cache the binding for its own interface. It cannot appoint another device, approve a transfer or override a revoked grant. Device replacement preserves the accountable principal. Changing an occupant or transferring an office still requires the governed succession procedure.

## Publishable definition

A package has one typed executable definition. Its object, lifecycle and authority sections may have separate version histories. The lock binds them, schemas, views, evidence profiles, capability manifests and scenario vectors into one immutable interpretation. Lower the typed source to the [canonical process-ir/1 representation](proof-packages.md#one-executable-meaning). Generate the graph, policy code, human decision tables and forms from that source. The publisher signs the reviewed interpretation and the source lock together. Reject differences between regenerated and supplied artifacts. Editing a rendering cannot alter authority. IDs remain stable across renames. Reject unknown fields and unsupported required capabilities. The [portable semantics](semantics.md) govern both compilation and evaluation.

- Object types specify section JSON Schemas, classification, required purposes, retention class, relationship cardinality and authoritative field sources. Many processes may reference a shared object. A case links participating objects and coordinates work through events.
- A lifecycle lists actions with a trigger (manual, committed event or durable timer), required current milestones, typed predicates, possible outcomes, permitted section writes, produced conclusions, invalidations, evidence requirements and requested effects. A step invokes exactly one record operation, built-in command or pinned module capability. Modules return proposals and evidence through the command boundary.
- Authority rules name permitted principal kinds, role or verified subject relationship, scope source, acceptance conditions, required independent approvals, qualification, expiry and separation constraints. Bind scope from object identity or validated signed facts. Resolve a caller-proposed resource reference against a verified relationship.
- Views specify bounded fields, row visibility, filtering, sort keys, redactions and freshness requirements. Work offers derive from eligibility. Create a durable work object for an independent deadline, assignment, conversation or escalation history.

Resolve imports from approved local content, sort unordered sets by ID and reject import cycles, unbounded automatic trigger loops, dangling references, provably impossible joins, conflicting writes, missing required independent roles and undeclared data flows. Require explicit bounds on automatic work. Report which reachable states were actually checked and any unproved obligations. Repeating manual actions consume a revision. Timers carry a due instant, generation and cancellation condition. A timer firing creates a system command subject to the same checks.

Simulate positive, denied, correction and alternate paths. Publication follows the [change process](process-governance.md), including when revising that process itself. A human publisher signs the exact reviewed packet covering the compiled digest, effects and disclosed data classes. Only explicitly self-managed, low-risk internal publication can use a disclosed first-party signature. Constitutional, external and high-risk changes require independent publication. Existing objects retain their lock. Migration requires a signed mapping of old to new sections, grants, milestones, timers and effects, a preview diff and fresh approval. Invalidate unmapped conclusions. The current constitution, live appointments, revocations, emergency blocks and stricter realm limits always apply over pinned definitions.

## Deterministic evaluation

1. Resolve the authenticated principal, object lock, parent relationships, policy snapshot, trusted clock and current head. An opening event reserves an empty object. Record business data through its first governed action.
2. Validate typed input. Resolve exact prior event references. All-of requires every named current fact. Any-of selects the first true branch after sorting branch IDs in ascending ASCII order. Use the [truth and selection rules](semantics.md#guards-and-support) for unknowns, absence and expired facts. Compare money in integer minor units with explicit currency. Compute totals and time at the authority.
3. Evaluate domain eligibility independently of authorization. Require both. Scope and purpose may only narrow through delegation. A role assignment needs an eligible assigner, required acceptances and an active interval. Check ancestors, revocation, proof freshness, human requirements and controller conflicts at use. A subject relationship confers only named actions. Never trust a caller's actor string.
4. Evaluate the selected outcome. A return for correction or denial is an accepted business outcome. An unauthorized request cannot produce such an outcome. Reject writes outside declared paths and concurrent changes to any relied-on version.
5. Compare normalized prior and new values. Invalidate conclusions whose continuing support changed, whose supporting evidence expired or whose dependencies ceased to hold. Propagate to a fixed point through exact event dependencies. Record causes and invalidations explicitly. Unrelated conclusions survive. Only a new authorized action can re-establish an invalidated conclusion. A changed input cannot be approved using its old review.
6. Commit the event and requested effects together. Check the target revision strictly. Compare cross-object dependency versions under lock at the specific scope read, including source generation, and invalidate via the reverse index. Parallel attempts each target a distinct child object. For large cascades, synchronously fence affected dependency generations and expand asynchronously. Block dependent use until coverage is complete. Recheck at dispatch. A changed fact never erases an executed effect. Require a separately authorized corrective action.
7. A final disposition closes ordinary edits. An eligible appeal creates a linked review object with its own independent assignment, evidence window and due time. A sustained appeal emits a superseding disposition or reopens the original through an explicit action. Preserve prior notices and send a correction if required.

## Compact conformance profile

[Process schema](../contracts/process.schema.json) defines a portable subset for comparing implementations. One JSON document represents a locked object with object-scoped roles, all-of dependencies, one positive outcome per action, fixed evidence kinds and optional effect. Each successful action establishes its own ID as a milestone and replaces its prior support. A repeat invalidates all transitively dependent milestones. Independent actions name prior action IDs whose accountable controllers must differ from the current controller. Evidence names represent already verified profiles in fixtures. Real evidence must bind the exact input versions. Denied vectors leave facts unchanged.

Full packages additionally support branching, predicates, time and multiple sections as defined above. The compact documents are fixtures, not deployable authority bundles. The same evaluation rules apply to machine-proposed and hand-authored definitions.
