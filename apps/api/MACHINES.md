# Delegate a workload

Run `web5 keygen /private/path/worker.json` on the worker host in a directory accessible only to the worker. The command creates a P-256 private key file with exclusive creation and mode 0600. Only the public key and machine identifier are printed. Never send the file to the console, model provider or another worker.

An organization owner uses the workload directory to sign a grant. Check the public key with the worker operator independently. Assign the actual human controller, an agent or system kind, provider account, roles, actions, allowed mission, account and case identifiers, per-task ceiling in cents and an expiry within one year. An empty list grants no targets in that category. A key can be enrolled only once in a realm. Each child needs a separate key and a separate owner's approval. The parent must be active, with the same provider, kind and controller. Every child permission, target, role, budget ceiling and expiry must be at most the corresponding parent permission. Machines cannot issue grants.

For automation the owner must also enable automation for the task and authorize a provider quota. Claiming a task does not imply dispatch approval. See the [worker contract](WORKERS.md). The model cannot authorize or publish its own result. A machine registered to the same controller as the submitter cannot independently review it.

The controller or an owner can sign a revocation. The next offer lookup, context read, task submission and delivery command independently check the current grant and all ancestors. Revocation invalidates descendants and marks interrupted running tasks uncertain. The reserved amount stays held for a human to reconcile. Expiry cuts access off by server time. The next successful mutation materializes any resulting task fences. Revocation cannot retract a previously disclosed prompt or unsend a released effect. Reconcile such effects with the provider before further action. Change a grant by revoking it and enrolling a new key.

## Transport

Sign JSON using `sign_request(private_key, origin, path, fields)` from [the Rust machine client](../../backend/src/machine.rs). Send the returned object over POST with application/json. Always pin the intended HTTPS origin and disallow redirects. The worker never sends a browser session or private key.

| Path | Fields | Response beyond realm, head, scoped actor and offers |
| --- | --- | --- |
| /api/machine/offers | realm | No other fields |
| /api/machine/context | realm, missionId, taskId | Only the permitted task context |
| /api/machine/effects | realm | Eligible delivery work for a runner |
| /api/machine/command | realm, head, id, cmd | Dispatch commands include eligible effects |

The client adds a random nonce to reads and expires requests after 90 seconds. The service accepts signed requests expiring within 120 seconds and consumes read digests once. The signature is a compact low-S P-256 signature over SHA-256 of the recursively key-sorted JSON array `["web5.machine.v1",origin,path,fields,expiresAt]`. The signed command fields include the ID, realm, exact input and previous head. Retries reuse those fields, even when re-signing after expiration. An ID cannot be rebound to different bytes. The committed event includes the signed assertion. Use the [passkey verifier](../verifier/passkey.ts) with independent enrollment pins to check delegation provenance.

The authority trusts the owner's controller assignment. Local private key files require host-level protection. A successful receipt proves what that signing key asserted, without independently attesting to the worker hardware or the truth of model output.
