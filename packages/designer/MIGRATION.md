# Signed process source and case migration

Use **Administration → Process packages** in an organization. This profile handles a single published business process per package. Every write requires a wallet approval. No endpoint directly installs a downloaded executable.

## Transfer a process between organizations

1. As a publisher in the originating organization, select a process and sign a package. Download the resulting JSON. Share it only with authorized recipients. It contains the source definition, actor assertion, publisher identifier, time and journal event signature.
2. Obtain the exact source realm and active service key fingerprint through a trusted channel independent of the file. If the issuer has changed keys, verify its transition chain and applicable trust window before trusting the replacement fingerprint.
3. As a designer in the receiving organization, load the JSON, enter the trusted identifiers and inspect the source. The preview checks the event digest, canonical source, realm, signing key and ML-DSA-65 signatures from both the service and the approving device. The receiving service checks the WebAuthn assertion and the device signature against the exact export request before creating a draft. Source trust depends on the pinned authority. The package alone cannot establish independent enrollment, source membership or freshness. Request the original journal and verify it separately if those assurances are required.
4. Sign the import. The exact package digest is recorded and duplicate import is refused. An independent change draft opens under the receiving policy at the original assurance level. Resolve required local delivery routes before import and follow the normal simulation, review, signing and publication path. The package transfers no existing approvals, agent permissions, contacts or external funds. The constitutional process and private first-party notes cannot be transferred this way.

## Upgrade cases without replaying effects

Publication pins future cases. To propose moving older cases, select the active family and inspect every row. A designer signs the preview digest. A publisher under a different controller must approve the same rows, release, policy and outstanding commitment snapshot.

- The evaluator retains a fact only if the objective and the entire action rule are identical, every prerequisite was retained and the evidence is still current. Renames, ambiguous mappings and changed dependencies require fresh evidence.
- Only open cases without an outstanding disposition, appeal or prior non-cancelled effect are eligible. A migration cannot complete a case. Ineligible rows keep their existing definition and commitments.
- The approving publisher signs each next row. A successful request stores one durable checkpoint, mapping, history entry and result. A changed case is skipped and identified for replanning. Changes to the approved release, authority or outstanding reservation snapshot block further processing. Resolve the cause, stop remaining rows and propose a fresh batch. A stopped batch preserves committed rows.
- Reservations stay on their original ledger or mission. The migration never spends, releases, duplicates or silently reallocates them. Cross-ledger conversion and automatic translation between arbitrary evidence schemas are unsupported.
- ML-DSA-65 is the only accepted source signature suite. Key rotation within this suite is supported via independently pinned service keys. This profile rejects unknown suites and does not claim cross-suite migration.

Run `bun test packages/designer/migration.test.ts` for stale checkpoints, persisted batches, reserve changes, independent approval, digest substitution and two-journal publication/import.
