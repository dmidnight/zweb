# Experimental X-Wing conformance lab

This unpublished Rust crate has only integration tests and development dependencies. It exposes no application API. No production protocol selects it.

The tests pin [RustCrypto x-wing 0.1.1](https://docs.rs/x-wing/0.1.1/x_wing/) and [draft-connolly-cfrg-xwing-kem-06, Appendix C](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.html#appendix-C). This draft combines ML-KEM-768 and X25519. All three public vectors were compared to the draft and RustCrypto’s packaged vectors. Tests check SHA-256 digests of the 1,216-byte public keys and 1,120-byte ciphertexts, then compare both 32-byte shared secrets to the published answers. The public inputs are for testing only.

After caching dependencies, run from this directory.

```sh
cargo +1.96.0 test --locked --offline
```

The strict decapsulator rejects non-contributory X25519 inputs. This local choice must be reviewed against the selected wire standard before adoption. Tampering can produce a different secret without an error. A KEM alone supplies neither sender authentication nor integrity for an application message.

Keep any future wire profile separately versioned. Require independently reviewed recipient key validation, authenticated negotiation, transcript and identity binding, key confirmation, authenticated encryption and downgrade rejection before use. A later draft or RFC requires fresh interoperability evidence.
