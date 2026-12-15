# Independent review handoff

Use this offline tool on the qualified release machine. It never creates keys, signs statements, sends evidence or deploys software. The [production requirements](production-readiness.md) describe the review criteria, public pins and evidence formats.

1. Complete release qualification, sign the manifest through the release owner and independently confirm the installed image ID. Set `WEB5_RELEASE_DIR` to the private release directory. Set `ZWEB_REVIEW_PINS` to the absolute path of a trusted directory containing the owner's `release.pem` and the selected reviewer's public key, for example `identity.pem`. Authenticate both ML-DSA-65 public keys by their SHA-256 fingerprints over the DER SubjectPublicKeyInfo through a separate channel. Keep private keys away from this tool.
2. Prepare a request using a private evidence file or a signed inventory of protected records. The destination must be a new directory under a trusted private parent outside the checkout. The last argument is a lifetime in seconds, from 1 to 2592000. This example allows one day.

```sh
bun run review prepare identity /private/evidence/identity.inventory /private/requests/identity-01 86400
```

3. Give the reviewer secure access to the unsigned draft, the reviewed evidence and the release materials needed to verify them independently. The draft contains the exact bytes of a proposed approval. It carries no authority on its own. The reviewer checks the full gate, evidence digest, commit, report, manifest, deployed image and dates. If any condition fails, withhold the signature. On acceptance the reviewer uses an independently controlled ML-DSA-65 signer on the exact bytes of `identity.json`, including the final newline. Use pure ML-DSA with an empty context and no external prehash. Place the resulting raw 3,309-byte signature alongside it as `identity.sig`. Never include pins or keys supplied by the request in the trust directory.
4. Verify the returned packet against the current release before importing it. Verification and import each recheck qualification, release signature, evidence, reviewer signature and freshness. The settlement review applies its additional evidence constraints even if the signature has more time left.

```sh
bun run review verify identity /private/requests/identity-01
bun run review import identity /private/requests/identity-01
bun run readiness
```

Import replaces that gate's active files in `reviews/`. Archive previous evidence privately first. Each file is installed by rename with the signature last. A crash can leave a partial packet and an import lock. Confirm no writer is active, preserve the files for investigation, then move the affected `GATE.import` directory aside and repeat the verified import. Run `bun run check:production` to check all gates together. An individual import never changes the release criteria.
