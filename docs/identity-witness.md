# Detached checkpoint witnesses

These optional Web5 receipts bind one portable identity log to a fresh verifier request. The wallet's KERI events have no native witnesses. Detached receipts leave those signed bytes unchanged and are specific to Web5. No blockchain, RPC endpoint or hosted directory participates.

## Policy

The verifier independently authenticates four distinct Ed25519 public keys controlled by separate operators. Keep this set stable for the identity. Never use keys or a request selected by the presenter. Three different signatures over the same request are required. Two sets of three from the same four overlap in at least two keys. With at most one faulty operator, at least one honest witness in that overlap must refuse an incompatible branch. This argument depends on durable witness state and fails across different policies.

Witnesses check a prefix of exact authenticated KERI event bodies and retain new bodies. They can learn the DID and correlate requests. A witness that sees a valid branch first can block another branch, including a legitimate attempt to recover. Two witnesses committing to each branch can halt progress. Investigate conflicts separately. There is no automatic fork choice, membership change protocol, global finality or guarantee that a later update does not exist.

## File exchange

Each operator runs this once in a private directory on its own machine and delivers the printed public key through an authenticated channel.

```sh
bun scripts/kel-witness.ts init witness.db
```

The database contains a plaintext signing seed and history. Protect it with restricted access and encrypted storage. Never send it with the receipts. Avoid cloning the signer, rolling its database back or restoring an older copy under the same key. Loss or rollback of state invalidates the safety assumption. Keep clocks synchronized.

The verifier checks the expected DID and any prior trusted head with the identity SDK, then issues a fresh request using the four pinned keys. Keep the original request locally and send copies with the public bundle to the operators.

```sh
bun scripts/kel-witness.ts challenge bundle.json "$W1" "$W2" "$W3" "$W4" > request.json
```

Each operator reviews the request and runs the following command using its own database. Return only the receipt. Use separate filenames when collecting responses.

```sh
bun scripts/kel-witness.ts receipt witness.db bundle.json request.json > receipt.json
```

The verifier checks three or four responses against the original request and bundle.

```sh
bun scripts/kel-witness.ts verify bundle.json request.json r1.json r2.json r3.json
```

Use the resulting witnessed status for that check alone. A request contains a random 256-bit nonce and expires after five minutes. It can be verified repeatedly during that interval. Generate a new request per decision and discard used requests. This check does not authenticate a live holder or authorize a transaction. Verify control and authorization separately.

## Implementation

The [SDK](../packages/identity/witness.ts) exposes challenge and verifyReceipts to browsers and Bun. Keep the verifier's request in trusted local state. The [CLI](../scripts/kel-witness.ts) uses SQLite with an immediate write transaction, full synchronization and a unique per-DID version key. It releases a signature only after committing the history. The signing primitive alone provides no prefix enforcement.
