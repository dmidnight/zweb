# Treasury serialization dependency

The signer builds [Postcard 1.2.0](https://crates.io/crates/postcard/1.2.0) with the `alloc` feature used by FROST and PCZT. The released FROST 3.0.0 manifest also enables Postcard's default `heapless-cas` feature. Cargo combines dependency features, so disabling defaults on a direct dependency cannot remove that request. The unused feature pulls in heapless 0.7 and atomic-polyfill.

The local Cargo patch applies only to the signer. It contains the unmodified Rust sources, README and both [MIT](postcard/LICENSE-MIT) and [Apache 2.0](postcard/LICENSE-APACHE) license texts from the registry archive. The sole change to the published manifest is setting `default = []`. Upstream tests, benches, lockfile and packaging metadata are omitted. No serialization code or ciphersuite has changed. Other binaries use the registry source directly.

## Verify provenance

The original [registry archive](https://static.crates.io/crates/postcard/postcard-1.2.0.crate) has SHA-256 `5431b3dcfdf6d1985c87d11f267a171c0dec0a8cd544c6727b747d36365f1fca`. Its source revision is [f02e1047](https://github.com/jamesmunns/postcard/tree/f02e1047fb7fcab023000aa63ffca06fea44836e/source/postcard). From the repository root, compare the exact build inputs with the archive.

```sh
set -eu
dir=$(mktemp -d)
curl -fsSL https://static.crates.io/crates/postcard/postcard-1.2.0.crate -o "$dir/source.crate"
echo "5431b3dcfdf6d1985c87d11f267a171c0dec0a8cd544c6727b747d36365f1fca  $dir/source.crate" | shasum -a 256 -c -
tar -xzf "$dir/source.crate" -C "$dir"
src="$dir/postcard-1.2.0"
dest=crates/treasury/vendor/postcard
diff -ru "$src/src" "$dest/src"
cmp "$src/README.md" "$dest/README.md"
cmp "$src/LICENSE-MIT" "$dest/LICENSE-MIT"
cmp "$src/LICENSE-APACHE" "$dest/LICENSE-APACHE"
sed 's/^default = \["heapless-cas"\]$/default = []/' "$src/Cargo.toml" | cmp - "$dest/Cargo.toml"
bun --no-env-file crates/treasury/verify-postcard.ts
```

The verifier hashes the compact JSON array of sorted relative paths paired with each file's SHA-256. It checks the local tree and the original subset after restoring the one manifest line in memory. The release inventory tracks the local build separately from the registry package. Keep auditing both sources and run the NU7 and NU8 signer tests after a change.

## Removal

On a compatible FROST release with Postcard defaults disabled, remove the local patch, vendored files, verifier and release inventory hook together. Refresh the treasury lockfile. Check the feature graph and RustSec results and run `cargo +1.96.0 test --locked --manifest-path crates/treasury/Cargo.toml`. If Postcard needs an earlier update, repeat the archive comparison and regenerate both pinned tree digests before qualifying the build.
