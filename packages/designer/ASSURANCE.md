# Receiver verification

Use **Assurance** in the organization to pin a verification key, view the installed evaluator digest, raise the publication floor or revoke a key. Only an owner may change policy. A policy edit increments its version and invalidates previously reviewed candidate checks. The minimum level cannot be reduced. A successor also inherits the previous publication’s minimum level.

For a standard publication the evaluator regenerates the compiled action graph and trace on each review, approval and activation. The packet binds the source, graph, objectives, before and after changes, reviewer decision and runtime fingerprint. The fingerprint covers each deployed package’s JavaScript modules, example definitions and the dependency lock. Rebuild after changing those files. Historical events retain their runtime identifiers. Retain historical builds separately for long-term reproduction. The digest does not attest to the host, installed binary bytes or displayed pixels.

## Enhanced and high

1. Operate the [checker CLI](../../apps/verifier/assurance.ts) on an independently controlled checkout of the same release. Install locked dependencies and Z3. Run `bun scripts/fingerprint.ts --check` after building. Create an ML-DSA-65 key once with `bun apps/verifier/assurance.ts --init /private/location/checker.jwk`. Independently confirm and enroll the printed public fingerprint. It is the kernel hash of the public JWK with `kty`, `alg` and `pub`. Never send the private JWK to the workspace service.
2. In Process studio, export the requested check for a saved draft. It includes process definitions, assignments and controller identifiers. Protect these files like other organization exports.
3. Run `bun apps/verifier/assurance.ts request.json /private/location/checker.jwk 8 > check.json`. The private JWK requires owner-only file permissions. Inspect the result before attaching it to the draft. The receiving runtime pins the request, checker, policy, level, executable, approval view and translation evidence. An organization trusting a compromised checker may receive an untruthful solver attestation. Enroll only an independently verified checker.
4. The enhanced check requires solver acceptance of both assignment feasibility and concrete witnesses. High adds two-worker finite exploration, graph-specific correction slices and separate review of the exact signed report. The receiver re-executes the bounded model. Examine depth, assumptions, representative schedules and omitted system behavior. These checks cannot show unbounded liveness.
5. A revoked checker cannot be pinned again. Existing cases and delivery dispatch depending on a revoked checker, an obsolete runtime or an insufficient floor suspend. Recording receipts and cancelling undelivered effects remain possible. Preserve the old report and reauthorize the affected process before resuming.

## Restricted formal scope

A formal request is refused by default. After enrolling an independent checker, the owner may explicitly approve the named scope in **Assurance**. The wallet approval binds the receiver runtime and exact statement catalog. A rebuild requires fresh approval for its new fingerprint. This approval does not itself authorize any publication.

The only permitted scope is `web5.positive-guards/1`. It covers positive dependency checks, topological ordering and permanent checker revocation. The business process must contain at most 48 human steps with no external effects. Procedure changes and first-party exceptions are out of scope. Export the request again after changing the policy. The verifier independently reconstructs the obligations, and the receiving evaluator checks the certificate and its actual target binding. Rejected, incomplete or substituted proof material cannot be replaced by a signed success claim.

The proof scope does not extend to the surrounding JavaScript application, operational authority decisions, storage, passkey implementations, external facts or delivery systems. A receiver requiring refinement for a broader target must decline. See [offline publication checks](../../formal/README.md) for the checker procedure and trust boundary.
