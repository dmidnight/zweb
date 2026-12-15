# Verification plan and limits

A claim needs a named model, assumptions, property and check. Keep formal tools outside request handling. The [portable manifest](proof-packages.md) carries evidence by digest and identifies the required methods. Verification runs during publication and import. No compiler or prover can determine that a witness actually told the truth.

## Checks in this repository

Run `bun run test` for fixtures and `bun run check:formal` with Z3 on PATH for the separate [SMT-LIB model](../formal/continuity.smt2). The latter uses quantifier-free linear integer arithmetic. For each pair the [runner](../tools/check-formal.ts) requires a counterexample under the weakened constraints and no counterexample under the strengthened constraints. A timeout, unknown, unexpected result or missing tool fails the explicit formal check. It does not silently pass. Reproduced with Z3 4.8.17. See the [Z3 arithmetic guide](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/).

| Fault admitted by the weak model | Strengthened condition | Remaining assumption |
| --- | --- | --- |
| Old grant reusable after restoring a stale duty epoch | Recovery generation exceeds the pre-loss grant generation and is checked on use | The generation survives outside the failed domain and grants cannot be reissued before reconciliation |
| Acting signer and incumbent both effective on the same exclusive duty | Incumbent suspension contains the entire acting interval | Correct scoped assignment, trusted clock and atomic cutover |
| Concurrent reservations exceed one bucket | Second reservation sees remaining capacity after the first | Serialization, one unit and no concurrent capacity adjustment |
| A boycott triggers an emergency path | The fallback requires a genuine shortfall in eligible seats | Independent certification of legally effective seats and fixed threshold |

These are checks of individual constraints. They do not prove a distributed service, implementation or protocol secure. The paired examples should change when the corresponding rule changes. Record both successful and failing traces.

## Wallet evidence

The command `bun run test:wallet` runs the [same wallet exercises](../scripts/wallet-acceptance.ts) as the complete release check. The following table defines the scope of each local result.

| Check | Evidence |
| --- | --- |
| local-records | Encrypted IndexedDB storage, tampering, multipart selection and record pagination |
| control-recovery | Fresh virtual passkey, offline restore and controller rotation |
| edge | Independent signed requests, role limits, rollback, replay and provider restart |
| directory | Three local peers, verified routing, enrollment and withdrawal |
| provider-wallet | Private settings catch-up, selective publication, retries and user consent |
| native-wallet | QR image scan, provider and app loss, verified file recovery, replacement and device revocation |
| cross-origin-wallet | Two TLS client sites with different WebAuthn relying parties and an independent relay on loopback |
| edge-lease | DID-authorized capacity, repeated payments and corrections against a synthetic local receiver |

For the [wallet independence exercise](acceptance.md#wallet-independence), test the [DID wallet](did-wallet.md) with independent clients and provider stores. Retain the build identities, verified history and service heads, device public key fingerprints, authorization scope, receipt checks, before and after content digests and denial results in the protected review packet. Document which endpoints were unreachable and prove the replacement client could start without the original host. Record the last authority update each provider actually observed. Show what happens to an offline replica that missed a revocation.

Separate simulated authenticators, distinct profiles on one machine, physical devices and independently implemented clients in the results. Only the corresponding test supports each claim. Exclude QR payloads, secret keys, reusable capabilities, private record contents and live endpoint inventories from published evidence.

## Which formal method to use

**Executable vectors** are mandatory for interoperability. Maintain independent implementations of contested decisions and compare outputs on the same clocked input. Include refusals, incomplete evidence and counterexamples. The checked-in example evaluators are illustrative subsets. They cannot substitute for agreement between independent implementations.

**Finite state exploration** is the right tool for interleaving failures. For independent-verification and high-availability claims, model two workers, one duty, one acting successor, one writer failover, an external receiver, an independent recorder and a partition. Enumerate delayed, dropped and duplicated messages, expiration, pauses, restart, restoration, revocation and recovery fencing through a stated bound. Require no stale grant acceptance or duplicate confirmed operation. Model lost acknowledgments as uncertain. Under explicit fairness and regained connectivity require reconciliation or a visible unresolved incident. Report explored bounds and traces. A tool such as [TLC](https://lamport.azurewebsites.net/tla/book-02-03-04.pdf#page=242) can check this finite model. No distributed model check has been run here.

**Lean 4** is appropriate for reusable invariants over histories of arbitrary length. Lean is an optional backend for formal-level publication. A realm that requires Lean must verify its proof artifacts before acceptance. No Lean kernel or translation certificate checker is implemented in this repository. [Lean's kernel checks proof terms](https://lean-lang.org/doc/reference/latest/). The preferable first theorem is revocation persistence through reassignment, including the same person returning.

1. Define grant identity by realm, recovery generation, duty, scope, appointment, duty epoch and parent chain. Define transitions for issue, delegate, withdraw, acting coverage, return and fenced restore. Recompute authority from the state. Do not take an authorization boolean as a hypothesis.
2. Prove by induction that after an epoch advances, no extension of a valid trace accepts that old grant or a descendant. Include termination of parent chains, non-reuse of epochs and monotonic recovery generation as checked transition obligations. A newly issued grant for a returning person remains possible.
3. Also target delegation attenuation, single effective exclusive signer, conservation through partial settlement and refund, and preservation of required human approval by compilation. For each prove a positive permitted example as well as the prohibition. A system that denies everything is safe in a useless way.
4. Require a pinned toolchain, review of axioms, no unfinished proof holes and a mapping from the typed model to executable behavior. Replay shared counterexamples against both implementations. Without verified refinement, the theorem covers the abstract model alone. The Rust evaluator, storage, signer, controller registry and clock remain separate trust obligations.

Use no theorem prover to infer incapacity, validate a model's judgment, adjudicate a disputed appointment or certify a legal mandate. Those decisions require admissible evidence and an accountable authority.
