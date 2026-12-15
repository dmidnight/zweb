# Operating a Zweb software factory

The first task independently reproduces the site shell from a pinned Git commit and checks two HTML rules. The output is a local review artifact. The workers cannot publish, change source, choose a shell command or spend. This workflow does not certify a full application build, resolve arbitrary issues, or measure defect recurrence.

## Run it against this repository

Use a local Git checkout, Bun 1.4.5 and the Rust toolchain used by the wallet. From the repository root run:

```sh
bun install --frozen-lockfile
bun run build
bun run build:backend
bun test scripts/factory-*.test.ts
bun scripts/factory.ts
```

The default commit is HEAD. Pass `--commit=<full lowercase commit hash>` for another locally available revision with the same site layout. Use `--optimized` with an already built release binary. Uncommitted changes are excluded. Do not run the worker implementation from untrusted revisions. A trusted checkout reads three data blobs from Git without checking out or executing candidate code. The TypeScript entry must be self-contained. The review shell omits media, fonts and the Pages asset version query.

The local run uses disposable test passkeys, a fresh Rust service, isolated temporary data, a signer and a witness. It rejects self-review, publishes an effect-free process through separate test accounts, denies an out-of-case command, executes three signed workloads in separate Bun processes, revokes each grant and checks rejection after revocation. The final test approval binds the recorded facts. Native replay verifies the witness, TypeScript replays the case, and the approval verifier checks the export. The coordinator generates all local test keys. Distinct keys on one machine do not establish independent human control.

The last JSON result with an `output` field names a private evidence directory. It contains the journal, comparison pins, approval report, three local builds and a result file. Protect these exports as operational data. On a live installation, independently retain the trusted signing fingerprint, witness pin, actor fingerprints and current head. Do not infer trust from a pin bundled with the evidence.

## Independent operators and real wallets

Enroll distinct humans with passkeys. Keep workload private keys and the reviewed worker checkout under each operator's control. The parent process of an unattended worker has access to its memory and output. Use separate hosts for independent custody. Use a fresh key pair per grant in a private directory outside the repository. Each operator runs only their own command:

```sh
umask 077
bun scripts/factory-operator.ts keygen implement /private/path/build.key
bun scripts/factory-operator.ts keygen test /private/path/test.key
bun scripts/factory-operator.ts keygen review /private/path/review.key
```

Each command prints separate ML-DSA-65 signing and ML-KEM-768 recipient public keys in unpadded base64url. Preserve case. Exchange these values over authenticated channels. The local key file holds separate signing and exchange secrets in plaintext. Never send it to a broker. Key generation refuses overwrite.

1. Print the process with `bun scripts/factory-operator.ts definition "$(git rev-parse HEAD)"`. In the hosted workspace (`/workspace/`), open the process editor and use the objective and exact actions printed, simulate, independently review, approve and activate. Open a case. Check that the final authorization has **no external effect**.
2. In Agents, grant only **Perform case steps** for this specific case. Use the signing public key, short expiry, zero cost cap, provider `local`, no mission or account and distinct controllers. Assign `implement` to an agent with role `developer`, `test` to a system with role `runner` and `review` to an agent with role `reviewer`. The owner who authorizes must be independent of the builder and reviewer.
3. Each operator constructs a private policy file with mode 0600. Authenticate the case definition, role, origin, exact commit and all six public keys independently before creating it. The exchange key is pinned here outside wallet enrollment. Replace all placeholders:

```json
{
  "stage": "implement",
  "origin": "http://localhost:4180",
  "realm": "organization-id",
  "caseId": "case-id",
  "commit": "40-lowercase-hex-digits",
  "keys": {
    "implement": {"signing":"ML-DSA-65-public-key","exchange":"ML-KEM-768-public-key"},
    "test": {"signing":"ML-DSA-65-public-key","exchange":"ML-KEM-768-public-key"},
    "review": {"signing":"ML-DSA-65-public-key","exchange":"ML-KEM-768-public-key"}
  }
}
```

4. The builder takes a job file containing only the current journal `head` (a `sha256:` digest) and current numeric case `revision`. Run the worker in its reviewed checkout with an unwritten output directory under a trusted private parent:

```sh
bun scripts/factory-operator.ts work /private/path/build.key /private/path/policy.json /private/path/job.json /private/path/build-out
```

5. By default the worker signs offline. Return only `build-out/response.json` to the broker. It contains the signed machine request, manifest digests, byte count and encrypted outgoing handoffs. Treat the request as a short-lived capability for this exact command. The broker submits its `request` unchanged to `POST /api/machine/command` at the pinned loopback origin within 90 seconds. A co-located operator may instead append `--submit` to do this once directly. Only `http://localhost:PORT` origins are supported. On timeout inspect the ledger before retrying. On a conflict refresh the head and revision, revalidate the assignment, and sign again into a new directory.
6. After the builder's fact commits, the other operators take turns. Each job must contain the refreshed `head`, `revision`, `prior` (the relevant encrypted object from `test.json` or `review.json`) and `expectedHandoff` (the matching hash from the signed implement evidence in the current case). Verify that pin against the trusted journal. Receiving a hash alongside its envelope alone does not establish freshness. Run the same work command with the appropriate key, policy, job and fresh directory. The receiving process authenticates the builder signature, decrypts the manifest and compares its independent build to that manifest. The reviewer also checks that there is a single local script reference and a no-referrer meta policy. These two checks do not constitute a security audit.
7. Verify all submitted facts in the wallet, including actor identity, commit, source and artifact digests, handoff commitments, review findings and any advisory digest. Revoke each grant after its work is accepted. The owner records a separate passkey-approved decision only after inspection. A different source commit requires a newly reviewed assignment.

Each delivery uses a fresh ML-KEM-768 encapsulation to the pinned recipient. The sender signs the envelope with its ML-DSA-65 signing key. The recipient verifies that signature before decapsulating. The transcript binds role, origin, realm, case, commit and all six pinned public keys. HKDF-SHA384 combines the shared secret, a fresh 32-byte salt and the SHA-384 digest of the authenticated context to derive the AES-256-GCM key. Encryption uses a fresh 12-byte nonce and a 16-byte tag. Payloads are limited to 32 KiB. The [Rust KEM implementation](../crates/kem/README.md) includes verification instructions for its compiled assets. Only the handoff payload is encrypted. The journal intentionally records hashes, actor IDs and findings. Compromise of retained exchange keys can expose historical envelopes. Operators must protect keys and authenticate assignments independently.

## Optional local model

Append `--model=NAME` to the isolated run or the review worker only. Use a trusted Ollama daemon with cloud support disabled on loopback port 11434 and a preinstalled local GGUF model. This option sends the pinned shell HTML and CSS to that local process. It never installs a model. The request has a 90-second deadline, 32 KiB per file and a 300-token output budget. If a requested model is unavailable the review fails. Untrusted text remains in `advisory.json` and only its canonical string digest enters the signed evidence. Review it as inert text. It cannot grant rights, select tools or authorize an effect.

## Brokered exercise with operator-held keys

To exercise the separate-key workflow with a disposable test realm, use `bun scripts/factory.ts --operators=/absolute/private/directory`. Before launching, put only the authenticated public keygen outputs in the broker directory as `implement.public.json`, `test.public.json`, and `review.public.json`. Keep private keys outside this directory.

For each stage the broker prepares `STAGE.policy.json` and `STAGE.job.json`. Check the policy against independent operator expectations before accepting. Run the corresponding command locally on the operator host, replacing the role as needed:

```sh
bun scripts/factory-operator.ts work /private/path/build.key implement.policy.json implement.job.json implement.out
```

Do not use `--submit` in this mode. Return only the completed response to `STAGE.out/response.json` on the broker. If transporting between hosts, use a trusted mechanism and rename a complete file into place on the broker's filesystem. Protect the broker directory and keep all shell outputs and secrets on their respective hosts. This is a rehearsal of independent worker custody. Its operator approval accounts are still test credentials.
