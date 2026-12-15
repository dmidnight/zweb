#!/bin/sh
set -eu
cargo test --locked
cargo build --locked
root=$(cat fixtures/root)
head=$(cat fixtures/head)
./target/debug/web5-audit fixtures/journal.json "$root" "$head"
reject() {
    if ./target/debug/web5-audit "$@"; then
        echo "Invalid export accepted: $1" >&2
        exit 1
    else
        test "$?" -eq 1
    fi
}
for invalid in corrupt mismatched substituted truncated extended trailing; do
    reject "fixtures/$invalid.json" "$root" "$head"
done
reject fixtures/journal.json "$root" "$root"
./target/debug/web5-audit gates fixtures/inputs.json > fixtures/actual.json
./target/debug/web5-audit fixtures/rotated.json "$root" "$(cat fixtures/rotated-head)"
./target/debug/web5-audit fixtures/multi.json "$root" "$(cat fixtures/rotated-head)"
reject fixtures/untrusted.json "$root"
reject fixtures/stale.json "$root" "$(cat fixtures/rotated-head)"
reject fixtures/rollback.json "$root"
