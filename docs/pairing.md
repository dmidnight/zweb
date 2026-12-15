# Device pairing wire profile

`zweb.pair/1` implements [DID-native wallet enrollment](did-wallet.md#pair-a-new-client). An enrolled administrator displays a QR code. The new client scans it and displays eight digits. The administrator enters those digits on the original client and confirms the specific device grant with a local authenticator. The new client verifies the result and protects its own signing key and the wallet file key with its own local passkey.

Clients can have different application origins, authenticators and storage providers. Both must reach the selected mailbox for this exchange. They can choose a different mailbox for a new exchange. A phone cannot use `localhost` to reach another computer. No shared application session is required.

## Encoding

* `J(x)` is UTF-8 JSON in [kernel canonical order](../packages/kernel/index.ts). Sort object keys recursively by UTF-16 code unit, preserve array order, use ECMAScript JSON string escaping and omit whitespace. Use safe integers. Reject duplicate fields, extra fields and noncanonical plaintext. The one exception to key ordering is the QR text, whose serialization order is fixed below.
* `H(x)` is the string `sha256:` followed by lowercase hexadecimal SHA-256 of `J(x)`. Hash a string with its JSON quotes. `SHA384(x)` takes raw bytes and returns 48 raw bytes. `B(x)` is canonical unpadded base64url. `||` concatenates raw bytes.
* `Sign(k,x)` is `B(ML-DSA-65.Sign(k,J(x)))` using pure ML-DSA with empty context. Public keys and signatures encode 1,952 and 3,309 bytes respectively. Use independent cryptographically random keys, secrets and nonces.
* `Seal(ikm,salt,aad,iv,data)` derives 32 bytes with HKDF-SHA-384 using the supplied input key material, salt and `info=SHA384(aad)`. Return `iv || AES-256-GCM(key,iv,data,aad)` with a fresh 12-byte IV and a trailing 16-byte authentication tag. Authenticate before parsing decrypted data. Every size below counts bytes before base64url encoding unless specified otherwise.

## Invitation

The QR and copy channel carry the same compact JSON object `T` in this exact field order, with a maximum length of 800 UTF-8 bytes.

```text
{profile,did,head,policy,issuer,relay,gateway,descriptor,expires,secret}
```

| Field | Required value |
| --- | --- |
| `profile` | `"zweb.pair/1"` |
| `did`, `head` | Self-certifying solo DID and verified controller head |
| `policy` | `H(last signed policy event)` before enrollment |
| `issuer` | `H(enrolling administrator's base64url signing public key)` |
| `relay` | Exact selected mailbox origin |
| `gateway`, `descriptor` | Both null for private discovery. Otherwise the explicit public resolver origin and `H(publication.descriptor)` |
| `expires` | Issuer Unix milliseconds plus 300,000 |
| `secret` | `B(S)` for a fresh nonzero 32-byte random secret `S` |

Origins must be exact HTTPS origins or HTTP localhost for development. Reject paths, credentials, fragments and redirects. Require `now < expires <= now + 330000` to allow limited clock disagreement. Reject changed field order or formatting. Use the parsed object in all canonical hashes, including `H(T)`. Never put the invitation, keys or comparison number into a URL, log or relay request.

Preview the DID and destinations locally before the receiving user consents to network access. Private pairing makes no directory request. For public discovery both clients separately send only `{did}` to `POST /api/edge/directory/resolve` at the gateway. Verify the returned [controller-signed publication](../packages/wallet/directory.ts) and any previous local checkpoint. Require the exact head, unexpired descriptor and matching descriptor digest. Every published origin and pin must occur together in the signed wallet policy, checked by the new client on opening the grant. The public list must be nonempty and may omit private providers. A lookup failure never authorizes a fallback provider.

## Request

The new device generates a fresh ML-DSA-65 signing key and independent ephemeral ML-KEM-768 key pair. Let `key` and `recipient` be the base64url encodings of its signing public key and 1,184-byte KEM public key. The request object `R` binds both to the complete invitation.

```text
signature = Sign(newDevice,["zweb.pair.request/1",H(T),key,recipient])
R         = {key,recipient,signature}
aad       = J(["zweb.pair.message/1",H(T)])
message   = Seal(S,iv,aad,iv,J(R))
slot      = H(["zweb.pair.slot/1","request",T])
```

The new device writes the message, limited to 16,384 bytes. The administrator's device reads it, opens it using the first 12 bytes as both IV and salt, validates the KEM key, verifies the signature and checks that the signing key has no existing grant.

Both sides compute `HMAC-SHA-384(S,J(["zweb.pair.compare/1",H(T),H(R)]))`. Interpret the first six bytes as an unsigned big-endian integer, take modulo 100,000,000 and left-pad with zeros to eight decimal digits. The administrator must enter the number displayed on the new device and confirm the requested access locally. Stop on mismatch, cancellation, expiry, an unauthorized signer or a change of policy during review.

## Grant

Append one signed event to the verified authority. Preserve the controller history, head, provider list, visibility and existing ordered device roster. Append exactly `{key,rights:["read","write","delete","admin"]}`. Require the signer to be the invited administrator and the immediate predecessor to equal `T.policy`. Validate the entire resulting authority `A` using the [policy rules](did-wallet.md#authority-and-service-records).

Encapsulate to `recipient` with ML-KEM-768 to obtain a 1,088-byte encapsulation `C` and a 32-byte shared secret `K`. The file key `F` is exactly 32 bytes. Reject the all-zero key.

```text
signature = Sign(admin,["zweb.pair.grant/1",H(T),H(R),B(C),H(A),B(SHA384(F))])
data      = F || J({authority:A,signature})
aad       = J(["zweb.pair.box/1",H(T),H(R),B(C)])
message   = C || Seal(K,S,aad,iv,data)
slot      = H(["zweb.pair.slot/1","grant",T,H(R)])
```

Persist the authorized policy locally before delivering the grant. Send the signed policy to affected DWNs and surface any failures. If delivery is uncertain, retry the identical sealed bytes for the same slot and expiry. If setup stops after authorization, remove the unfinished device and propagate the revocation. Deleting a relay message or closing the QR cannot revoke a signed grant.

The new device splits off `C`, decapsulates locally, authenticates the box and splits off `F`. Verify the entire signed extension, the exact device and provider lists, `H(A.events.last.body.signer) == T.issuer`, the invitation's DID, head and predecessor, and the administrator signature over this transcript. Any failure prevents installation. A valid grant contains the current authority, including its solo history and the roster for this controller epoch. It excludes the controller, successor and other devices' signing secrets. Previous epochs' device rosters are excluded, so historical deletion receipts requiring those rosters can remain unresolved on a new client.

Register a local passkey and install only while the link remains live. Never overwrite existing keys. Erase transient secret buffers on completion, cancellation or expiry. The installed wallet can communicate directly with its DWNs after the mailbox or original application shuts down.

## Mailbox

Send JSON POST requests without credentials, redirects, caching or referrer. Use a fresh invitation per enrollment. The two slot labels are independent. Neither a slot label nor relay access grants wallet authority.

| Path | Request | Success |
| --- | --- | --- |
| `/api/edge/relay/put` | `{slot,ciphertext:B(message),expires:T.expires}` | `{ok:true}` |
| `/api/edge/relay/get` | `{slot}` | `{ciphertext:B(message)}` or `{ciphertext:null}` |

The reference relay accepts 28 through 6,815,744 decoded bytes, at most 9,087,659 base64url characters. It rejects writes outside the invitation time window. Slots are write-once until expiry. Repeating identical bytes and expiry succeeds without extending lifetime. Conflicting writes return HTTP 409. Reads are non-consuming. Poll empty slots at one-second intervals and stop on expiry or cancellation. The reference client limits each transport operation to three attempts on transient failures.

The relay keeps bounded volatile state. It can drop, delay, replay or correlate messages by timing, size and network metadata. The public gateway learns the requested DID. Keep the invitation channel private and compare digits in person. Anyone who sees the QR can attempt enrollment or interfere with delivery. Only an approved recipient with the matching KEM secret can open an authentic grant.

The [client implementation](../apps/console/src/local-pair.ts), [protocol tests](../apps/console/src/local-pair.test.ts) and [relay](../backend/src/relay.rs) exercise these constraints.
