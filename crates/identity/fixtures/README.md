# KERI interoperability vector

[**keripy.json**](keripy.json) contains an inception and one rotation generated and checked using [KERIpy 1.3.6](https://pypi.org/project/keri/1.3.6/) in a temporary CPython 3.13 environment. All three seeds are public test data. Never use these keys for real identities.

The upstream verifier checks KERI events, signatures and key succession. The outer JSON bundle, raw signature transport, DID representation and choice of key management are Web5 conventions. This test does not establish full CESR wire interoperability or test witness consensus.

## Reproduce

1. Use three transferable Ed25519 `keri.core.signing.Signer` instances. For the first, use 32 bytes of value 1 as the raw seed. Use 32 bytes of value 2 and then 32 bytes of value 3 for the others.
2. Use each signer's `verfer.qb64` as its public key. Compute each next key commitment with `coring.Diger(ser=next_key.encode(), code="I").qb64`. The digest covers the UTF-8 qualified key string.
3. Call `eventing.incept(keys=[first], ndigs=[second_commitment], code="I")`. Rebuild with `serdering.SerderKERI(sad=icp.sad, makify=True, saids={"d":"I","i":"I"})`. Setting the prefix code alone leaves the default event digest at BLAKE3.
4. Call `eventing.rotate(pre=icp.pre, keys=[second], dig=icp.said, ndigs=[third_commitment])`. Rebuild with `serdering.SerderKERI(sad=rot.sad, makify=True, saids={"d":"I"})`. Both events use KERI 1.0 JSON and no witnesses.
5. Sign each event's exact serialized bytes with `signer.sign(ser=serder.raw,index=0)`. Use the first signer for inception and the second for rotation. Store the UTF-8 message and the unpadded base64url encoding of the 64 raw signature bytes in each row.

## Independent replay

Reparse each row using `serdering.SerderKERI(raw=row["raw"].encode())` and convert the decoded signature to `keri.core.indexing.Siger(raw=decoded,index=0)`. Check each prefix against the DID suffix. With a fresh temporary `keri.db.basing.openDB`, initialize `eventing.Kever(serder=icp,sigers=[first_signature],db=db)` and call `kever.update(serder=rot,sigers=[second_signature])`.

The accepted final event digest is `IMNLya3M7pywGdRLEIp-VC2S4DYW_4BDDqedOBLtyHN4`. Replacing the rotation signature with the inception signature and replaying from a fresh database raises a validation error for missing verified signatures.

A reverse-direction check produced the same two events and signature bytes using the TypeScript SDK. In a separate run the SDK produced inception with seeds 4 and 5, followed by 20 rotations using seeds 5 through 24 as committed signers and seeds 6 through 25 as successors. Each seed was the stated byte repeated 32 times. Both the SDK and KERIpy replay reported the same final digest `IPCiUkOv6qaq5Dbq-CUUhiVoDl51zuv4dRJDmV1zWzLU`. This also exercises the transition from a single hexadecimal sequence digit to two digits.

The Rust SDK reproduced both bundles exactly using `create` and `rotate` with the same signer seeds and their successors' raw public keys. Its verifier returned the same final digest for the 20-rotation run.
