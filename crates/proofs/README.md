# Private age predicates

The `zweb.age.cl.v1` profile uses [AnonCreds CL signatures](https://github.com/hyperledger/anoncreds-clsignatures-rs) and hidden integer predicates. A trusted issuer signs a known birth date and last valid date alongside a blinded holder secret. Each presentation proves knowledge of that credential, that birth date is at or before the required cutoff, and that the last valid date has not passed. The presentation carries no raw date, signature, holder DID or credential ID.

## Build and test

Run from this directory. Safe-prime generation takes variable time. Use release mode for testing. Run issuer key generation on a dedicated trusted native device. Keep private keys in protected storage. The browser needs only holder and verifier operations.

```sh
cargo +1.96.0 build --release --locked
cargo +1.96.0 test --release --locked
rustup target add wasm32-unknown-unknown --toolchain 1.96.0
cargo +1.96.0 install wasm-bindgen-cli --version 0.2.130 --locked
cargo +1.96.0 build --release --locked --lib --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/zweb_proofs.wasm
```

The native program at `target/release/zweb-proofs` reads one JSON command on stdin and returns JSON on stdout. Use private pipes. Key generation and wallet commands output secrets. Disable logging, shell tracing and terminal capture. The Rust and WASM entry point `execute` takes a JSON string and returns a JSON string or an error. Reject errors and interrupted workers. The input limit is 96 KiB. Limit execution time, memory and concurrency separately in the calling process. Never expose this generic command dispatcher as a network service.

## Exchange

Each command carries the `op` field and the listed inputs. The [integration test](tests/age.rs) exercises the complete exchange.

| Actor | op | Inputs | Returns |
| --- | --- | --- | --- |
| Issuer | keygen | none | publicKey, privateKey, keyProof |
| Issuer | offer | none | nonce |
| Wallet | blind | publicKey, keyProof, nonce | request, state |
| Issuer | issue | publicKey, privateKey, original nonce, request, birthDate, today, validUntil | issued package including dates |
| Wallet | accept | publicKey, state, issued | private credential |
| Wallet | prove | publicKey, credential, policy, now | presentation |
| Verifier | verify | publicKey, presentation, policy, now | valid true or error |

The issuer must establish the date from an authoritative source, authenticate the applicant, and consume each original offer nonce once. Send only the blinded request to the issuer. The holder keeps state and credential confidential. Protect the issued package in transit. Never send it to the verifier. Dates use YYYY-MM-DD and are encoded as integers in YYYYMMDD order. The profile permits up to 31 calendar dates inclusive and has no online revocation. Reject this profile if current nonrevocation is required.

The verifier independently pins a shared issuer public key dedicated to this schema and creates a policy. Use a fresh random 32-byte nonce rendered as lowercase hex. The exact audience must be the authenticated verifier origin, HTTPS or loopback HTTP. Include a user-facing purpose, an age threshold of 18, 21, 25 or 65, and issuedAt and expiresAt in Unix seconds. Use trusted local Unix seconds for now. The challenge expires within 300 seconds or at the UTC day boundary, whichever comes first. February 29 birthdays reach the threshold on March 1 in non-leap years. This convention requires review against the applicable policy. Both sides hash the recursively sorted compact JSON array containing the profile name, issuer public key and policy with SHA-256 as the CL presentation nonce.

The verifier must use its own outstanding policy, authenticate the audience, and atomically consume a successful challenge once with the protected action. This stateless cryptographic library alone accepts a replay for the same still-valid policy. Never trust a caller-supplied key, verification time, policy, or valid flag. Before proving, the wallet checks the authenticated origin, displays the policy, limits repeated threshold probing, and obtains consent.

## Boundaries

A copied holder secret and credential can be shared. Knowledge of a secret alone does not prove identity or liveness. Presentations are randomized, but issuer keys, repeated threshold queries, accounts and network metadata can still correlate people. Avoid per-person issuer keys and presentation logs. Existing signed JWT credentials require separate CL issuance. This profile uses classical cryptography and has not undergone independent security review. It makes no claim of full AnonCreds wire compatibility. Review cryptographic dependencies, side channels and key lifecycle before relying on it for regulated decisions.
