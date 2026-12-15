# Offline shielded treasury signer

This Unix CLI runs one participant per device. It uses [Zcash Foundation RedPallas](https://github.com/ZcashFoundation/reddsa) 0.5.2 with [FROST rerandomization](https://docs.rs/frost-rerandomized/3.0.0/frost_rerandomized/) 3.0.0. It relies on the [wallet library](../treasury-wallet) to inspect NU7 and NU8 V6 Ironwood PCZTs. The DKG transport and account file format are Zweb-specific. No compatibility with Zodl's wallet format or other multisig coordinators is assumed. Obtain independent cryptographic and operational review before custody of real funds.

From this directory run `cargo +1.96.0 build --locked --release`. The executable is `target/release/zweb-treasury`. Test with `cargo +1.96.0 test --locked`. The integration test uses three separate processes on one machine with ephemeral keys, a synthetic Ironwood PCZT, and no broadcast.

The signer disables an unused embedded serialization feature. See [Postcard provenance and verification](vendor/README.md) for the exact Cargo change, source checksums and removal instructions.

## Security requirements

- Use isolated trusted devices, an encrypted local volume and a dedicated owner-only directory (0700). Set `umask 077`. Provide absolute paths, private regular input files (0600), and fresh output names. Key files are plaintext inside your encrypted volume. Secure swap, backups and local access. Avoid shell history, process recording, shared folders, remote terminals, snapshots and concurrent jobs. Never transfer a member file to the coordinator or the DCX service.
- Use private authenticated transport for each participant. CLI messages are one JSON value per line. Use a local pipe with a trusted coordinator or secure manual transfer. Large messages can exceed a terminal's line length. Participants must authenticate identities and independently compare full DKG confirmation digests before continuing. The program cannot verify the identities of people comparing these values. Anyone controlling the threshold can bypass application governance.
- Keep output private. The view file contains the group public package **and full viewing authority**. Share the exported incoming key only with the dedicated receiver. A public key, threshold or incoming fingerprint alone cannot prove how a third party generated its keys. Witness the ceremony independently.

## Formation

For two of three, start the following process once per participant on three different devices. Replace 1 with the device's assigned index, 1 through 3. Each path is local. Supported group sizes are 2 through 32 with a threshold of at least two.

```sh
zweb-treasury dkg 1 2 3 /private/group/member /private/group/view
```

1. Collect each device's first JSON line into an array. Supply that same array on one line to each process, including the recipient's own entry. For both rounds join the emitted objects unchanged with commas inside square brackets. Keep the compact UTF-8 encoding, sorted object keys and a single LF terminator. For 32 members the second array can approach 10 MiB. Use pipes or files on a trusted machine.
2. Compare the printed confirm values across **all** devices using a separately authenticated channel with the agreed roster, signer indices and threshold. The `zweb.treasury.dkg/2` confirmation uses SHA-384 over the profile and roster indexed by participant number. It covers the round-one packages, entropy commitments and each device’s fresh ML-DSA-65 public key and signed ML-KEM-768 recipient certificate. Each signer supplies the agreed string on a line with JSON quotes. Abort on any discrepancy.
3. Each signer emits a round-two object containing individually encrypted packages. Deliver a single array of all such objects to each signer. The [Zweb recipient envelope](../authority/storage.md) uses a separate ML-KEM-768 encapsulation, HKDF-SHA384 and AES-256-GCM for each recipient. The `treasury.dkg` context binds both identities, direction and the confirmed roster digest. Each recipient verifies the sender’s ML-DSA-65 signature before opening. The two transport keys stay in memory for this ceremony only. Committed private contributions combine by XOR to supply viewing material. The group key and shares are normalized to even Y together.
4. Compare the resulting group summary and confirm digest across every device again. Supply the quoted confirmation string only after independent agreement. The CLI writes the private member and view files, then prints the common summary. If any device fails, quarantine partial files and repeat formation with fresh paths before accepting deposits.
5. Run `zweb-treasury verify-group /private/group/view` independently and compare the resulting group key, threshold, member count, group digest and incoming fingerprint to the ceremony record and vault registration. This checks local structural consistency. It cannot authenticate an unsupervised ceremony.
6. Use `zweb-treasury export-incoming /private/group/view /private/group/receiver.ivk` for raw incoming material. The file is the 64-byte external incoming key. Install under the receiver's fingerprint naming convention. For the wallet tool use `zweb-treasury export-view /private/group/view /private/group/fvk` and then `zweb-treasury-wallet export-ivk /private/group/fvk /private/receivers` on the trusted device. Keep the 96-byte FVK away from the DCX host.

## Signing

The post-quantum transport protects the private exchange during key generation. Zcash spending still depends on RedPallas signatures and the consensus rules of the selected pool.

A separate trusted wallet constructs an Ironwood-only PCZT. The input package is exactly the exported payment package object, excluding envelope metadata. Use one shared unsigned transaction for the entire proposal. Compare its session hash independently across signers.

```sh
zweb-treasury inspect /private/group/view /private/payment.json /private/input.pczt
zweb-treasury sign /private/group/member /private/payment.json /private/input.pczt "$APPROVED_DIGEST"
zweb-treasury aggregate /private/group/view /private/payment.json /private/input.pczt /private/signed.pczt
```

1. Inspect on every device. Check the origin, authenticated handoff, current membership, policy, proposal, recipient, amount, fee, network, block expiry and trusted UTC time. Compare the digest with the **independently approved** SHA-256 digest in the current organization system. Never automatically substitute the inspect output for APPROVED_DIGEST. The CLI checks the bytes and terms. It does not authenticate governance decisions or detect later revocations offline.
2. Start sign on the selected devices. Each emits commitments and waits. Supply the same single-line array of commitments, including each signer's own entry, to all participating signers. Each process consumes its nonces in memory exactly once. One share per real spend is generated with its PCZT randomizer. No nonce is written to disk or supplied by the coordinator. An interrupted run before releasing shares requires new commitments from all parties.
3. Each participant emits one shares message. The aggregator accepts the commitments array followed by the array of all corresponding shares, each on its own line. The signature is checked against the actual randomized spend key. The resulting signed PCZT still requires separate proving, finalization, broadcast and chain reconciliation.
4. Preserve the private directory including hidden .signed-* markers. An atomic, durable marker is required before releasing shares. A failed ceremony after marker creation needs explicit reconciliation. Do not delete markers or restore stale state to retry a payment. Markers prevent duplicate local authorization only. Disjoint quorums, cloned keys and rollback can defeat this protection. Require unique proposal reservations at the organizational boundary. Once released, signatures may remain usable until chain expiry even when a local mandate ends.

Plan for succession before accepting deposits. Back up shares separately with equal or stronger isolation. A lost quorum can make funds unrecoverable. Replacement uses a fresh DKG and transfer authorized by the old quorum. Removing a person's office does not erase an existing share.
