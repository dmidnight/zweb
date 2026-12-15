#!/bin/sh
set -eu
cargo test --locked
cargo build --locked
root=$(cat fixtures/root)
head=$(cat fixtures/head)
./target/debug/web5-audit fixtures/journal.json "$root" "$head"
if ./target/debug/web5-audit fixtures/corrupt.json "$root" "$head"; then exit 1; fi
if ./target/debug/web5-audit fixtures/journal.json "$root" "$root"; then exit 1; fi
./target/debug/web5-audit gates fixtures/inputs.json > fixtures/actual.json
./target/debug/web5-audit fixtures/rotated.json "$root" "$(cat fixtures/rotated-head)"
if ./target/debug/web5-audit fixtures/untrusted.json "$root"; then exit 1; fi
