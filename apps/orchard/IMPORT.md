# Import a shielded Ironwood receiver

Create a dedicated issuer account in a wallet that supports exporting a mainnet [ZIP 316](https://zips.z.cash/zip-0316) Unified Incoming Viewing Key (UIVK) containing an Orchard component. Keep the wallet backup and all spending authority offline. A UIVK lets a holder identify incoming payments and read their amounts and memos. Restrict both the export and the derived file to trusted systems.

On a private Unix machine, create a private directory outside the checkout. Place the protected wallet export there as `issuer.uivk`. From `apps/orchard` run

```sh
umask 077
cargo +1.96.0 build --release --locked --bin import-ivk
target/release/import-ivk "$HOME/private/issuer.ivk" < "$HOME/private/issuer.uivk"
```

The importer reads one encoded key from a pipe or redirected file. It rejects interactive input, full viewing keys, other networks, missing Orchard components and invalid Orchard scalars. The destination must be new. It receives only the Orchard incoming key as 128 hexadecimal characters with mode 0600. Discard any incomplete output after an I/O failure. Never paste key material into shell arguments, application logs or chat.

Expose only the derived file to the isolated receiver process as a read-only mount. Set `WEB5_ORCHARD_IVK_FILE` to the mounted path. Ensure the receiver UID can read the file. Verify a derived receiver against the intended issuer wallet before advertising prices. Retain access to the prior viewing key for any outstanding orders during rotation.

## Pool and key compatibility

[The NU7 protocol specification, page 15](https://zips.z.cash/protocol/nu7.pdf#page=15) describes payments to Orchard-protocol addresses in the **Ironwood pool**. [ZIP 326](https://zips.z.cash/zip-0326) describes the wallet transition and key derivation choices. Export the external incoming key for the actual Ironwood receiver in the wallet. Do not assume an old account export matches the wallet’s current derivation. Verify the selected address and incoming payment detection in that wallet. This receiver checks submitted transaction IDs. It cannot discover other payments, recover an account or track its spendable balance.

The Rust service accepts Ironwood bundle outputs using the Orchard protocol and a version 3 note. It rejects transactions containing transparent inputs or outputs, coinbases and payments lacking an Ironwood output to the selected address. The receiving address is a mainnet Unified Address with one Orchard receiver. The project retains the Orchard name for this key type and configuration. [Tachyon](https://zcash.github.io/pqzcash/zoodles/spend-authorization/recovery-tachyon.html) is a separate protocol design. The current verifier supports no Tachyon receipts or post-quantum security claim.

## Process boundary

Run `web5-orchard serve` with a private socket directory (mode 0700), an absolute `WEB5_ORCHARD_SOCKET` path and the incoming key file configured above. Restart the receiver after changing keys. Use a separate offline backup and confirm there are no unresolved payments first. The web service receives access to the socket only. The service reads a single big-endian u32 length followed by JSON for each connection and replies with the same framing. Invalid proofs yield JSON null. A successful response discloses only the address and a verification flag. The caller must still verify chain membership, block depth and transaction ID via a trusted validating node.

Run `cargo +1.96.0 test --locked` for the deterministic NU7 V6 encrypted Ironwood note, key import and isolated Unix socket tests. The fixture uses dummy proof and signature bytes. Never fund its public test address.

Use `web5-orchard check` to verify socket connectivity and address generation. It prints no address. The optional `web5-orchard query` client takes one JSON request on standard input and prints one JSON response. It needs only the Unix socket. Keep the socket private because it authorizes queries about incoming payments.

From the workspace root, `bun --no-env-file scripts/orchard-test.ts` starts a temporary Docker project, verifies the encrypted Ironwood fixture from a keyless client container, checks amount, recipient and transaction substitutions, then removes its project and volumes. The test has no live node, payment or wallet dependency.

## Provider vaults

Keep the node operator's key in `WEB5_ORCHARD_IVK_FILE`. Provision a separate external Ironwood incoming key for each provider vault. The operator cannot use a viewing key to spend. However, the receiver process and its administrator can observe incoming payments across provisioned providers. Organizations requiring stronger confidentiality should operate their own isolated node.

From `apps/orchard` on a trusted machine, follow the import procedure above with a separate provider export and destination. Compute the vault identifier before installing the incoming key. Keep the original file for recovery on a protected volume.

```sh
umask 077
cargo +1.96.0 build --release --locked --bin web5-orchard
mkdir -p "$HOME/private/vaults"
id=$(target/release/web5-orchard fingerprint "$HOME/private/provider.ivk") &&
    test -n "$id" &&
    test ! -e "$HOME/private/vaults/$id.ivk" &&
    cp -n "$HOME/private/provider.ivk" "$HOME/private/vaults/$id.ivk"
```

The identifier is SHA-256 of the 64 raw incoming key bytes encoded as 64 lowercase hexadecimal characters. Independently verify its association with the intended vault and its signing quorum before authorization. The identifier alone proves neither spending control nor quorum policy. Check a derived address with the independent signer wallet. Never send the underlying key to the marketplace application or publish it.

Set `ZWEB_VAULT_KEYS_DIR` **only on the receiver** to an absolute directory mounted read-only, mode 0700, containing only ordinary owner-private files named `<id>.ivk` with mode 0600 or 0400. The receiver UID must have read access. Keep the path and its parent directories under trusted control. The receiver loads up to 4096 keys at startup and rejects malformed entries, links, mismatched fingerprints and repeated incoming authorities, including attempts to reuse the operator's incoming scalar under another diversifier. Restart after provisioning. Keep retired keys installed until pending and disputed orders have been reconciled. Losing a configured key prevents verifying its outstanding payments.

Both address and verify requests support the optional string field `vault`. Omission selects the legacy operator receiver. A present identifier must match the provisioned key exactly. The response echoes that identifier, including for decrypted receipts. Invalid selectors, explicit null and unknown vaults fail closed. The caller must compare both the returned vault and the derived address to the pinned order. Requests without a vault retain the original response shape.
