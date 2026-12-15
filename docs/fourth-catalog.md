# Fourth-domain trial · museum catalog

The [catalog entry](../examples/fourth-catalog.json) was authored from the [compact schema](../contracts/process.schema.json) and [process model](model.md) before consulting the live evaluator for integration. The domain concerns an internal release decision with no public upload. The inventory number is stable. The text of the caption may change without changing the inventory number.

The manuscript author also has reviewer privileges. Their attempt to proofread the same manuscript must fail. An independent reader can check the text and separately match the inventory number. A third wallet releases the record. Correcting a spelling error invalidates both the editorial check and release. The inventory match must retain its exact original support. A second release requires a fresh check.

## Assumptions recorded before integration

- Role names are portable IDs. A realm must be able to assign designer, reviewer and publisher. The schema does not declare supported roles or describe role provisioning.
- All identifiers under `independentOf` refer to prior actions. The model describes controller independence. The JSON schema cannot express the validity of those references by itself.
- An evidence name identifies a previously validated evidence profile. The package carries no schema or resolver for those profiles. An actual museum would need a validator linking each artifact to its accession number and version.
- The terminal release is internally correctable. A publication with an irreversible delivery would need a separate retraction process.

## Reproduction

From the checkout, install dependencies with `bun install --frozen-lockfile`, install Chromium with `bunx --bun playwright install chromium`, then run `bun run build` and `bun scripts/fourth-catalog.ts --retain`. Use a host with Unix sockets and loopback networking. The trial starts an isolated workspace service with empty storage, separate custody and witness processes, and three independent browser contexts with virtual WebAuthn authenticators. It clears the inherited deployment settings in the test process. It does not sign in to an existing wallet or use a model. Without `--retain`, the temporary records are removed at exit.

With retention selected, the final message supplies the exact standalone verifier invocation. The retained directory contains the unencrypted trial journal, expected service and witness fingerprints, actor key pins, expected head and verifier report. Keep those files private. The trial obtains service pins directly from its launched services and participant fingerprints from the newly enrolled wallets. In a real installation, verify these bindings through a separate trust channel.

The expected result is three participants and 18 verified approvals. Both previous releases remain in the event history. Only the final one remains current. The evaluator replays the complete signed book. The independent verifier checks the signatures, witness receipt, continuity, expected head and request digests. A copy with altered release evidence must fail verification. The offline verifier does not independently decide whether the museum's editorial standards were met.

## Findings

A separate agent authored the document using the compact contract and process model. This is an automated integration exercise, not certification by an independent museum team. The workflow and correction required no domain code. The first integration attempt exposed a draft-versus-definition shape error in generic delivery validation. The shared runtime was corrected and the same definition succeeded. The trial also identified these barriers to independent adoption.

1. The compact document describes actions but lacks a normative wallet request mapping for publishing a new package, supplying evidence and selecting a publication packet. The runner needed implementation-specific knowledge of the live API and digest encoding. The compact command schema uses evidence digests while the live editor accepts evidence text.
2. Passkey independence proves separate keys and authorizations in this test. A single test harness can enroll all three. Production admission must establish separate accountable controllers outside this harness.
3. Independent human onboarding, identifier mapping, profile qualification and actual accession-record verification remain unproven. A13 remains open until an outside team can reproduce the journey from published contracts alone.

## Wallet request mapping for repeat trials

These implementation notes close the request-mapping gap for this example. They were written after the initial attempt. A subsequent independent tester should record any additional assumptions needed.

Use the enrolled wallet's same-origin cookie and JSON POST requests. Omit fields whose values are undefined. Hash each value by recursively ordering object keys in JavaScript string sort order, retaining array order, serializing compact JSON in UTF-8 and prefixing the lowercase SHA-256 hex digest with `sha256:`. The [runner](../scripts/fourth-catalog.ts) provides an executable mapping independent of the UI’s command helper.

- Before a write, compute the digest of `["web5.command.v1", path, input]`. Join uses `{"tokenHash":hash(token)}` for the signed input and sends the actual code solely to the authenticated join endpoint. Request `/api/auth/approve/options` with `{digest}`, use the returned WebAuthn options to sign, then send `{requestId,response}` to `/api/auth/approve/verify`. Attach the returned one-time `approvalId` alongside the original input fields for that write.
- Under `/api/org/`, the author calls `create` with `{name}`. The returned book includes a realm ID, a head digest and the current state. The author calls `invite` twice with `{realm,head,roles}`. Assign the reviewer role to one participant and publisher to the other. Each accepts via `join` with `{token}`. Use `read` with `{realm}` for a fresh book. Reads do not require a new approval.
- Use `/api/org/command` with `{realm,head,id,cmd}` for each step below. Choose a unique request ID. Refresh and review after any competing update. A failed attempt cannot consume a case revision.
- Author sends `design.draft` with `draftId`, the complete `definition` and `process` set to the definition's object ID. For each subsequent design action, include the draft ID, current draft revision and current packet, taken from the matching entry in `book.state.designer.drafts`. Author sends `design.simulate`. Reader sends `design.review` with decision `accept` and a review note. Publisher sends `design.approve`, then `design.activate`.
- Author sends `case.open` with a fresh case ID, title and process ID. Use `case.act` with `caseId`, the current revision from `book.state.cases.items`, action ID and textual evidence. Every command uses `cmd.type` for the command name. Submit caption, proofread, catalog-match and release. Replace the caption and check which facts survived before resubmitting proofread and release.
