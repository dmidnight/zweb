# if-watch 3.2.2

Original authors David Craven and Parity Technologies Limited. The [upstream package](https://crates.io/crates/if-watch/3.2.2) offers MIT OR Apache-2.0. This copy uses the MIT option. Upstream provided the license identifier in the manifest and README without a separate license file. The attached MIT text and this notice accompany the copy.

The original release archive has SHA-256 `71c02a5161c313f0cbdbadc511611893584a10a7b6153cb554bdf83ddce99ec2` and [source revision f6271229](https://github.com/libp2p/if-watch/tree/f6271229b3505bb1e245aad3d078bf571bb4e20e). The Rust sources, example and README are unchanged. The manifest comes from Cargo.toml.orig with the five Linux dependency updates from [upstream proposal 55](https://github.com/libp2p/if-watch/pull/55) (commit b30a9c1a43a1553710ca247fa5707d28ab9dd179) by cen1. This is a local patch. The proposal was unmerged at the time of adoption.

The dependency changes move netlink-packet-core to the 0.9 line and remove the unmaintained paste macro dependency. Run `bun --no-env-file scripts/verify-if-watch.ts` from the repository root to check the source and both lockfiles. Remove this patch when an upstream release supports the maintained dependency graph and the corresponding Linux and macOS discovery tests pass.
