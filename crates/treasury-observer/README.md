# Independent settlement observer

The observer is a private, read-only CLI on an independently administered host. Its sole job is to bind an already approved payment to confirmed shielded transaction effects. It cannot sign a transfer or broadcast. Keep this executable, the full viewing key (FVK), the Zcash RPC cookie, the observer signing key and its journal outside the web service. A full viewing key reveals confidential wallet activity. Use a dedicated observer account and encrypted local storage. The observer never needs a spending share.

## Setup

Use a trusted build from this directory. Initialize once, without shell tracing, on a private volume. The directory must be new.

```sh
umask 077
cargo +1.96.0 test --locked
cargo +1.96.0 build --release --locked
target/release/zweb-treasury-observer init /private/observer
```

Copy only the public JWK `/private/observer/public.json` to the service at its configured `ZWEB_OBSERVER_JWK_FILE` path. Check the key independently before handing off a payment. Retain the same observer for outstanding handoffs. Protect the directory and its backups from rollback, loss and concurrent writers. A separate observer state for the same key defeats replay protection.

Initialization creates a private 32-byte `observer-ml-dsa-65.seed` and a three-field public key with `kty` set to `AKP`, `alg` set to `ML-DSA-65`, and `pub` containing the 1,952-byte public key in unpadded base64url. Keep the generated public file intact. The observer checks it against the seed before signing each statement. Each signature covers the compact UTF-8 JSON statement with sorted keys, including its profile, and encodes 3,309 bytes as 4,412 unpadded base64url characters. These signatures authenticate the observer's assertions. Zcash spending and consensus have their own cryptographic requirements.

## Observe a payment

Get the package digest independently from the organization's authorized approvers. Compare the entire payment policy and package on the observer's trusted host. Check that the transaction was signed under that authorization. The observer requires an operator-authenticated digest, and has no independent copy of the organization's passkey approval ledger. Never expose it as a general signing endpoint. Never accept both package and digest from an untrusted submitter.

Supply the exported payment JSON, original private PCZT retaining spend and output data, the vault's raw 96-byte FVK and a local mainnet Zakura RPC authentication cookie. All input files must be private regular files owned by the observer OS user with mode 0600 or 0400 and only one link. For a separate Zakura user, provision a fresh owner-only cookie through a protected channel. Keep the observer and its full viewing key outside the application stack. Use an independently administered node.

The default RPC URL is `http://127.0.0.1:8232/`. The optional `ZWEB_ZCASH_RPC_URL` accepts only HTTP on port 8232 for IPv4 or IPv6 loopback, `localhost` (mapped to IPv4 loopback), or the exact service name `zakura` on the observer's private Compose network. Never use the service name outside that isolated network. Redirects and proxies are disabled. The observer checks a recent mainnet tip and the current and next consensus branches, including the NU8 transition at height 3,685,000. This RPC check alone does not prove PCZT support for a given branch.

```sh
target/release/zweb-treasury-observer observe /private/observer \
  /private/payment.json "$REVIEWED_DIGEST" /private/payment.pczt \
  /private/wallet.fvk /private/zakura.cookie
```

The [wallet verifier](../treasury-wallet/) checks an Ironwood-only transaction plan. The observer requires the vault's group key and incoming fingerprint, exactly one non-change payment, exact amount and recipient, fee within the approved ceiling and matching expiry height. For a [ZIP 244 transaction without transparent inputs](https://zips.z.cash/zip-0244) the shielded signature digest is the transaction identifier. The observer uses this digest in RPC display byte order to check inclusion and at least ten confirmations against the operator's synchronized mainnet node. The service independently checks its own configured depth, transaction inclusion and handoff state before settlement. Wall-clock expiry prevents new authorization but does not erase an already transmitted transaction.

Pass the resulting transaction ID, fee and ML-DSA-65 signature to the authorized officer for reconciliation. The signed statement uses profile `zweb.vault.settlement/1` with digest, transaction and fee. The CLI records both transaction-to-instruction and instruction-to-transaction bindings before returning the signature. Repeating the same observation is safe. Conflicting bindings fail closed. If evidence is missing, contradictory, or a reorganization occurred, reconcile the original payment independently. Never authorize a second transfer based only on a failed observation.

The tests use a real offline PCZT fixture and controlled chain responses. They do not exercise mainnet or prove a node's honesty. This component requires independent cryptographic review before use with funds.

## Close a predecessor vault

Use the original observer and its complete journal. Obtain the successor closure statement and the reviewed digest through independently authenticated channels. Confirm both policy digests, the realm, both vault IDs, the ledger digest, and every sweep transaction against independently retained payment authorizations. For each sweep, use the observation procedure above to verify its approved amount and destination. Check that the destination belongs to the replacement custody group.

The signed statement uses profile `zweb.vault.closure/1` and exactly these additional fields: `realm`, `predecessor`, `successor`, `oldDigest`, `newDigest`, `ledgerDigest`, `height`, `remaining` (the string `"0"`), and `sweeps` (an array of distinct lowercase transaction IDs). The review pin is `sha256:` followed by the lowercase SHA-256 hex digest of compact UTF-8 JSON with lexically sorted keys. Keep the array order intact.

Before signing, independently rescan the full predecessor wallet through the indicated height. Include all receiving addresses and change, check pending receipts and outstanding spending instructions, and confirm that no unspent funds remain. Do not sign if any source is stale or missing. The final flag is the operator's explicit attestation of this review.

```sh
target/release/zweb-treasury-observer close /private/observer \
  /private/closure.json "$REVIEWED_CLOSURE_DIGEST" /private/zakura.cookie \
  --confirm-zero-balance
```

The observer checks the exact mainnet tip before and after the sweep checks. Each listed transaction must have a matching bidirectional record in its prior payment journal and at least ten confirmations on the active chain. If the tip moves, refresh the statement and repeat the review. Submit the returned `{statement,signature}` to the wallet promptly. An empty sweep list still requires the full balance review and tip checks.

The chain checks cannot establish the completeness of a shielded wallet scan or exclude later deposits. Zero balance is a trusted observer assertion at a specific height. Keep monitoring old receivers after retirement. The old signing quorum can still spend any funds subsequently sent there.
