# Signed mission worker

Use a separate ML-DSA-65 signing key and independent journal key per worker host. The keygen command creates both and prints only the public identifier and verification key. The CLI performs one explicit operation at a time and has no shell, browser, payment or arbitrary tool interface. Model output is an unverified text proposal. A reviewer under a different controller must check it. A machine recommendation never counts as final human acceptance.

## Enroll and limit access

From the repository root, build the service with `cargo +1.96.0 build --locked --manifest-path backend/Cargo.toml` and add `backend/target/debug` to PATH. Keep the machine key, worker configuration, journal and optional provider token outside source control. Run as a dedicated non-root user. All private files must be mode 0600 and the journal directory mode 0700.

```sh
umask 077
mkdir -p .local/worker
web5 keygen .local/worker/private.json
```

Share only the printed public key and identifier with the organization owner. The owner registers the machine with a known controller, role matching the task, provider account identifier, eligible mission IDs, expiry, cost ceiling and actions `work.claim`, `work.renew` and `work.submit`. A separate reviewer needs the reviewer role with `work.review` and optionally `work.dispute`. The owner must include each worker in the shared provider quota, authorize automation on the task and its prerequisites, and authorize worker disclosure for every linked note.

Save the following structure as `.local/worker/config.json`. Replace identifiers with the actual grants. Use the exact API origin without a trailing slash. A remote API requires HTTPS. A local API accepts HTTP localhost. The model tag and expected revision are operator-supplied evidence. Use a locally installed model with a stable tag.

```json
{
  "origin": "http://localhost:4180",
  "realm": "<organization realm ID>",
  "provider": "<provider account identifier>",
  "adapter": "ollama",
  "model": "<installed model tag>",
  "revision": "<pinned model revision>",
  "endpoint": "http://127.0.0.1:11434",
  "cost": 0,
  "keyFile": ".local/worker/private.json",
  "journalDir": ".local/worker/journal"
}
```

Relative paths resolve from the working directory. Local model calls require a loopback origin and zero provider cost. Protect the local model service from unauthorized access and disable remote forwarding. The software cannot prove where a model endpoint performs computation.

## Work and recover

```sh
web5_mission_worker() { web5 worker .local/worker/config.json "$@"; }
web5_mission_worker offers
web5_mission_worker claim "$MISSION_ID" "$TASK_ID"
web5_mission_worker inspect "$MISSION_ID" "$TASK_ID"
web5_mission_worker preview "$MISSION_ID" "$TASK_ID"
web5_mission_worker run "$MISSION_ID" "$TASK_ID"
```

Offers reveal eligible metadata. The authority reserves the full task ceiling in both ledgers and consumes one call at claim. The worker sees only the authorized context after claim. Preview prints potentially private contents. Limit terminal access and avoid logging it. A signed dispatch fences the invocation across machines, even if two copies of the key are running. A dispatch is never repeated automatically.

One-hour leases renew every ten minutes during execution. A call is limited to 45 minutes, 32 KiB of context and 1,024 requested output tokens. The authority enforces a four-hour lease lifetime. Use `web5_mission_worker renew "$MISSION_ID" "$TASK_ID"` before expiry for an approved delay. A change of authority or a paused mission may prevent further renewals.

If a completed result failed to commit, inspect current offers first. If the same lease is running with a saved result, use `web5_mission_worker recover "$MISSION_ID" "$TASK_ID"` on the original host. This authenticates the AES-256-GCM journal record under a per-attempt key derived from the independent journal key, checks all input bindings again and resubmits the same request identifier without calling the provider. A committed result is already pending review. A missing or corrupt result, interrupted inference, expired lease or changed assignment requires investigation. Preserve the dispatch marker. The owner reconciles cost against provider evidence after interruption or expiry. Never infer a zero charge from a timeout.

## OpenAI-compatible chat adapter

Use `"adapter":"chat"` and configure a single trusted HTTPS origin that implements `/v1/chat/completions`. The endpoint must honor the configured model tag, JSON output, token ceiling and a **hard, independently enforced flat request price** in USD cents. Set `cost` to that charge, including fees. This adapter does not meter variable-rate billing or certify the model revision. Do not configure a variable or uncapped provider. For bearer authentication set `tokenFile` to a separate private file. No bearer token enters a prompt, result or journal.

The authority's worker-disclosure flag alone does not authorize hosted disclosure. Read the exact content and terms using preview. Check authorization to send every source and prerequisite to this provider, then explicitly pass the resulting digest for that one lease.

```sh
web5_mission_worker run "$MISSION_ID" "$TASK_ID" "$APPROVED_DIGEST"
```

A different origin, model, price, task, lease, prompt or context invalidates the approval. This CLI guard assumes a trusted operator and runtime. An untrusted host with a workload signing key could bypass client controls. Use separate service identities, a provider gateway with enforceable limits and network egress controls.

## Independent review

An independently enrolled reviewer uses `inspect` to obtain the pending result digest. Submit a private JSON file containing `digest`, `verdict` and `evidence`. Supported verdicts are `accept`, `return` and `dispute`. A dispute also requires `reason`. The CLI never derives approval from proposal content.

```sh
web5_mission_worker review "$MISSION_ID" "$TASK_ID" .local/worker/review.json
cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml worker::
```

The worker unit tests substitute local transports for API and model calls. Exercise signed grants separately in the [domain journeys](../../scripts/decisive.md). They require no model accounts and make no billable calls.
