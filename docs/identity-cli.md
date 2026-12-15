# Portable identity without a wallet server

After `bun install --frozen-lockfile`, run the following from the repository root. The commands work offline and need no account, DNS, RPC node or running service. They use the same key history, encrypted signing key and recovery files as the portable wallet.

## Create and resolve

Choose a private encrypted volume outside the repository and any cloud sync folder. Put a unique high-entropy passphrase of at least 14 characters in a file readable only by your user (mode 0600). Set `PASS_FILE` to its path and `PRIVATE` to a directory on that volume. Leave out `--pass-file` to pipe one line from a trusted password manager. Do not put the passphrase in command arguments.

```sh
bun run identity create "$PRIVATE/v1" --pass-file "$PASS_FILE"
bun run identity resolve "$PRIVATE/v1/history.json"
```

The output directory must be new. The command writes five owner-only files into this staging area. A failed write may leave a partial directory. Only use the output after a successful exit.

- **history.json** is the shareable signed log. Keep a backup and record its latest verified `head` independently. Sharing the log reveals which keys belong to the same DID.
- **key.json** is the encrypted operational key. Keep it separate from its passphrase.
- **share-1.json**, **share-2.json** and **share-3.json** protect the next key. Immediately move each share to a separate secure location. Any two can take over the identity. Never archive or synchronize the staging directory as a whole.

Resolving a file replays the events to derive the DID document. The short DID alone does not locate this file. A peer can send the history directly or host copies anywhere. Compare the DID to an independently authenticated identifier. Supplying a trusted head checks that the history contains it. A matching prefix cannot exclude competing later branches or prove freshness.

## Prove possession

The verifier generates a random nonce and sends it to the holder along with the intended audience. The holder checks that audience and signs the challenge. These commands use a single shell to illustrate both roles.

```sh
NONCE=$(bun run identity nonce)
AUDIENCE=urn:example:verifier
bun run identity prove "$PRIVATE/v1/history.json" "$PRIVATE/v1/key.json" "$AUDIENCE" "$NONCE" --pass-file "$PASS_FILE" > "$PRIVATE/proof.json"
bun run identity verify "$PRIVATE/v1/history.json" "$PRIVATE/proof.json" "$AUDIENCE" "$NONCE" "$TRUSTED_HEAD"
```

Set `TRUSTED_HEAD` to the independently recorded event digest. The verifier supplies the audience and nonce from its own outstanding challenge, checks the returned DID against the expected identity and consumes the nonce exactly once. The CLI is stateless. The calling application must enforce expiry and atomic replay protection. This profile signs a domain-separated challenge bound to the DID and event head. It establishes possession at the supplied history version and makes no claim about a person's name or authority.

## Rotate or recover

Obtain the latest history and two matching recovery files from separate locations. Use owner-only permissions for secret inputs. Check the history against your trusted head before proceeding. Never perform a second rotation from the same source version. Doing so creates a fork.

```sh
bun run identity resolve "$PRIVATE/v1/history.json" "$TRUSTED_HEAD"
bun run identity recover "$PRIVATE/v1/history.json" "$SHARE_A" "$SHARE_B" "$PRIVATE/v2" --pass-file "$NEW_PASS_FILE"
bun run identity resolve "$PRIVATE/v2/history.json" "$TRUSTED_HEAD"
```

The `rotate` command performs exactly the same transition as `recover`. Two shares reconstruct the previously committed key locally. This key signs the next event and becomes the active key. The command creates a new successor and three replacement shares. Separate the new shares, protect the new signing key, update the trusted head and redistribute the updated public history. Former recovery files can reconstruct the newly active key. Retire them securely once backups are verified. If the previous shares were exposed, use another rotation with fresh shares on a clean device and check for conflicting histories.

Recovery restores DID control only. It cannot retrieve an account, passkey or encrypted records. It cannot force another party to accept your history, replace an already committed key with an arbitrary new one or reverse a fork.

## Check interchangeable mirrors

The optional online lookup accepts up to eight operator-supplied URLs. Use only locations you trust to receive this query. Each mirror learns that you requested this DID. Use an independently saved head or a dash for first contact.

```sh
bun run identity lookup "$DID" "$TRUSTED_HEAD" "$MIRROR_A" "$MIRROR_B"
```

The command requests histories in parallel, verifies each independently and accepts a longer signed extension of the same history. It reports failed sources, rejects competing valid branches and rejects histories missing the pinned event. An unavailable mirror cannot block a valid response from another. Even unanimous responses cannot guarantee global freshness. This command uses explicit mirrors. The [networked wallet](node.md) can discover providers from the bare DID after publication.
