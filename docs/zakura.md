# Private Zakura mainnet node

The standard wallet and self-hosted DWN need no blockchain. To add a full mainnet node to the network stack, run the following from the project root. Use the same Compose project name throughout.

```sh
bun run compose:zakura
bun run zakura:status
docker compose -f compose.yaml -f compose.node.yaml -f compose.zakura.yaml exec -T web zweb-node zcash-tip
```

`bun run compose:zakura` also verifies the wallet’s authenticated RPC path. If Compose omitted the wallet’s second bridge during recreation, the launcher reconnects only that wallet to the existing Zakura bridge after checking project ownership. A reachable node still syncing is allowed to start. An unexpected connection or tip error exits nonzero and leaves services running for inspection. Rerun the command after correcting the fault.

For just the initial sync, run `docker compose -f compose.yaml -f compose.zakura.yaml up -d --wait zakura`. Allow hundreds of GB of disk space and substantial bandwidth. Monitor Docker disk usage. The node makes outbound connections and other peers can see its IP. It restarts unless explicitly stopped. To pause, use `docker compose -f compose.yaml -f compose.zakura.yaml stop zakura`. Never use `down --volumes` on a real deployment.

Docker health means authenticated RPC responds. Status reports local height, a rough estimate that can be inaccurate during bootstrap, and the peer count. Only a successful **zcash-tip** verifies the mainnet tip, branches and freshness required by the wallet. No prices, receiver keys or payments are enabled by starting the node. Wait for synchronization before adding [shielded payments](../apps/api/X402.md).

The [Compose overlay](../compose.zakura.yaml) pins [Zakura 1.10.0](https://github.com/zakura-core/zakura/releases/tag/v1.10.0) by image digest. **Upgrade before height 3,728,739**, its reported support limit. Review upstream releases and update both image references, the status limit and consensus checks together. NU8 activates at height 3,685,000. The last NU7 block already requires NU8 for the next block. The offline treasury signer checks the branch against expiry. Avoid scheduling a signing session across activation. See [treasury compatibility](../crates/treasury-wallet/README.md).

Only the node mounts the persistent chain database after initialization. The web service reads the rotating authentication cookie through a separate read-only mount. There are no published node ports. Keep other containers off the dedicated bridge. The host and Docker administrators remain trusted. Do not copy a Zebra database into the Zakura volume.

## Existing receivers

The receiver overlay now requires an explicit chain source. In existing Compose commands insert `-f compose.zebra-external.yaml` before `-f compose.zec.yaml` to keep the previous external network and cookie volume. The compatibility adapter uses the existing zebra alias with WEB5_ZEBRA_NETWORK and WEB5_ZEBRA_COOKIE_VOLUME overrides. It starts no node. To migrate, sync Zakura separately, drain pending receipts, replace the external adapter with `-f compose.zakura.yaml`, retain receiver configuration and verify the tip. Never combine both adapters.

Native services can set ZWEB_ZCASH_RPC_URL and ZWEB_ZCASH_COOKIE_FILE together. Conflicting legacy settings fail closed. An independent treasury observer should run with its own trusted node and cookie.

## Offline integration check

After `docker compose build web`, run `bun run test:zakura`. This starts a unique temporary project with internal networks and empty volumes, tests authentication, disconnects the temporary wallet from its RPC network, verifies automatic reconnection and repeat checks, and verifies wallet refusal of an unsynchronized tip, then removes only that project. It needs the pinned image and does not download the chain.
