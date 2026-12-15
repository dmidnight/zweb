# Ironwood vault viewing and transaction review

Build the local tools from the repository root. Run the interoperability tests with synthetic, unspendable notes and a local Merkle tree.

```sh
cargo +1.96.0 build --release --locked --manifest-path crates/treasury-wallet/Cargo.toml
cargo +1.96.0 test --locked --manifest-path crates/treasury-wallet/Cargo.toml --features fixture
```

## Receiver provisioning

Run [threshold key generation](../treasury/src/main.rs) on independent trusted devices. Authenticate participants out of band and verify the full group descriptor and vault fingerprint independently. An even-y RedPallas verifying key supplies the first 32 bytes of the full viewing key (FVK). The group must also agree on 32 bytes of high-entropy secret material, kept separate from individual signing shares.

The local derivation profile uses rejection sampling. Append the normalized group key, shared entropy, four-byte little-endian counter starting at zero and one byte (0 for nk, 1 for rivk) to the ASCII domain `zweb.ironwood.fvk.1`. SHA-256 each input and concatenate the group key, nk and rivk. Accept the first of up to 512 counters that passes the Orchard FullViewingKey decoder. Back up the resulting account, signer shares and viewing material securely. This derivation is specific to this vault profile and does not imply seed or wallet import compatibility.

On a trusted private filesystem, export the binary 96-byte FVK using the threshold CLI. Make a new owner-only directory for the receiver. The incoming viewing key (IVK) is sufficient for invoice matching. Keep the FVK and all signing material away from the marketplace.

```sh
crates/treasury/target/release/zweb-treasury export-view /private/group /private/vault.fvk
mkdir -m 700 /private/incoming
crates/treasury-wallet/target/release/zweb-treasury-wallet export-ivk /private/vault.fvk /private/incoming
```

The command prints SHA-256 of the raw 64-byte external IVK as lowercase hex. Compare it to the expected vault ID before securely installing the new `<id>.ivk` file on the receiver. The file contains 128 lowercase hex characters, has private permissions and cannot be overwritten by this command. Use only trusted parent directories. The fingerprint identifies a receiver across invoices. Anyone with the IVK can read incoming amounts and memos. Treat it as confidential. Use `receiver FVK_FILE INDEX_HEX` with an 11-byte index (22 hex characters) to independently derive the corresponding mainnet unified address for an invoice.

## Spending

A compatible external wallet builds and IO-finalizes a fully disclosed PCZT. Keep this file private as it may embed viewing keys and note data. Run `inspect FVK_FILE PCZT_FILE` offline with owner-only files. The result includes transaction expiry height, fee and output amounts in zatoshis, addresses, change classification and the exact shielded signing digest. Compare all fields to independently authenticated withdrawal approval before entering the threshold ceremony. Prevent terminal and log capture.

The Rust library restricts signing to mainnet NU7 and NU8 V6 Ironwood, at most 64 actions, external payments with empty ZIP 302 memos and internal change. It verifies real inputs against the expected FVK, validates dummy signatures, checks net value and note commitments, re-encrypts value-bearing outputs, verifies each randomized spend key and supplies its randomizer to threshold signers. The standard PCZT Signer checks externally produced signatures and returns a signed PCZT only if every unsigned spend has one valid signature and the signing digest is unchanged.

The review tool does not authenticate organizational approvals, verify chain membership or broadcast. Independently check tip, transaction expiry and payment policy. A separate prover and transaction extractor must verify and finalize the transaction. The fixture feature is for local tests only. This implementation has not been independently audited. Never use synthetic test accounts for funds.


The wallet accepts branch `77190ad9` from height 3,543,405 and `42e13092` from 3,685,000. Both inspection CLIs report `consensusBranchId`. They reject unknown branches and expiry heights outside the branch. Offline inspection cannot establish tip freshness. Independently verify the branch for the next block and the remaining expiry window before authorizing.

The [official zcash_primitives 0.32.0 release](https://github.com/zcash/librustzcash/tree/99b07e291458c3c94e836471d707838632e8d620) is pinned by commit because the registry build of PCZT 0.10.0 predates NU8. Cargo needs access to this source on a cold build. The release inventory records these packages with the exact Git revision. Run `cargo +1.96.0 test --locked --features fixture` for offline branch and signature checks.
