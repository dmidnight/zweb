# Zweb node specification

Zweb is a working title. Release surfaces use the configured product name. A public name requires separate clearance.

## One deployment

The [DID wallet](did-wallet.md) creates and controls identity locally. A Rust node can run tenant storage, a libp2p swarm, a Kademlia provider directory, signed identity exchange and replication together. Each role is replaceable. No operator is required to register the wallet, issue its identity, authorize a new device or remain online for another client to verify authority. Hosted applications may maintain their own sessions for their own resources. Running storage gives an operator a reason to keep discovery online. A node's durable peer identity is independent of tenant signing keys. Node operators choose separate resource budgets for public traffic, cached histories and private storage. Controllers choose whether to publish. No network authority flows from a tenant to a router or vice versa. The existing signer and checkpoint witness keep separate keys and trust boundaries.

The base deployment remains private and loopback-only. Networked deployments use explicit bootstrap multiaddresses, persisted peers and independent seeds. Suitable reachable nodes serve DHT queries. Restricted clients can query without advertising inbound service. Private overlays and offline operation must remain possible. TCP and QUIC, local discovery, address confirmation, stale-peer eviction, bounded concurrency, request timeouts, per-peer limits, cache limits and operator bandwidth ceilings protect availability. Mobile clients can delegate retrieval to a gateway while verifying events locally. Bootstrap peers have no authority over returned answers.

## Discovery and replication

The [credential marketplace](marketplace.md) shares the swarm and publishes signed, expiring issuer offers under separate discovery keys. Catalog payloads, public identity histories and private application data have distinct storage and validation rules.

For a [solo DID](wallet-identity.md) beginning with `did:zweb:solo:I`, derive a stable provider key by SHA-256 over UTF-8 of `zweb.discovery.v1` followed by a zero byte and the complete canonical DID. Use a dedicated Kademlia protocol and bounded request-response protocol. Store peer advertisements separately from signed histories. For a `did:zweb:solo` lookup, a resolver requires a matching `zweb.solo/1` history with a valid inception, precommitted successor keys and an ML-DSA-65 signature on every event. The libp2p transport uses a separate Ed25519 peer identity. Treat transport and routing as untrusted. Ask multiple independent providers, prefer compatible extensions, preserve a trusted prefix, reject rollback and quarantine competing branches. A self-certified result has unknown global freshness. Fresh witness checks require an independently pinned quorum. No route or cache entry grants authority.

A [witnessed group](pq-operations.md#add-offline-co-approval) uses `did:zwebpq` and a distinct [two-route lookup](../crates/authority/src/discovery.rs). Check its signed locator against the history, network, epoch and expiry. The group refreshes its own authorization to advertise. A peer cannot renew that consent on its behalf.

Public solo history may be served by independent replicas. Eligible nodes renew advertisements and retrieve verified changes, including while the original device sleeps. Losing all copies ends availability, not ownership. Restoring the public log allows republication. Withdrawal stops local advertising and cannot retract third-party copies. Private identities have no announcement. Unlisted sharing requires a separate high-entropy capability and no public DID announcement. Discovery can reveal requests, timing and network addresses. Explicit service configuration, signed by the controller and bound to the current identity state, designates authorized data endpoints. Serving a history never authorizes a peer to receive personal records.

### Finding storage from a DID

Route service descriptors separately from solo histories under the SHA-256 digest of UTF-8 `zweb.wallet.services/1`, one zero byte and the UTF-8 DID. Use `/zweb/<overlay>/services/1.0.0`. The request is a CBOR text string containing the DID. The response carries the canonical JSON publication as CBOR text. Verify the full signed response before advertising it. A node can serve these public records without accepting private data or operating a workspace account for the subject.

Use the [DID wallet protocol](did-wallet.md) for the authenticated descriptor, authority proofs and wire formats. Keep the signed solo key history independent of service configuration. Changing a storage provider does not require rotating the DID.

1. Resolve and verify the DID history locally. A phone can ask an untrusted gateway to fetch the same data as a native peer. Pin a previously authenticated head, including one authenticated during pairing. Prefer verified compatible extensions. A cache, mirror, DHT peer or QR transport alone cannot establish freshness.
2. Verify the controller-authorized service descriptor against that exact DID and current history head. Check its version and validity, reject rollback and stop on conflicting updates. A head change requires a descriptor authorized for the new head. Retain a separate checkpoint for service changes.
3. Project only verified entries into the DID document's `service` array. Each storage destination needs its authorized endpoint and provider signing key pin. Verify the provider before sending private requests. If no valid descriptor exists, report that storage is unavailable while preserving the independently verified DID. Never substitute a gateway URL, the history publisher or the application origin.
4. Use a device or agent authorization to request data directly from the designated DWN. Each node verifies the proof independently. Reading a descriptor does not confer access.

**Private by default.** Deliver private routing data inside the authenticated encrypted pairing exchange. Keep it out of public documents, QR payloads, DHT advertisements and gateway queries. A public DID can have private storage. A fully private DID can pass its history through the same protected exchange. Public lookup by DID alone requires explicit publication, a path into the overlay and an available copy of the authorized descriptor and history. Publishing an endpoint may expose a relationship or network address even after withdrawal.

## Tenant storage and delivery

The node accepts client-encrypted records with authenticated scope, immutable identifiers, integrity checks, explicit read and write authority, quotas and idempotent retries. Keep secrets, content names and recipient metadata inside encrypted envelopes when possible. Separate tenant storage and access checks from the public routing cache. The recipient controls decryption material independently of the node. Support fan-out across independently chosen providers and require a configured number of distinct verifiable acknowledgments. Delivery, acceptance, replication and evidence of ongoing retention are different promises. Support encrypted inboxes, resumable synchronization and subscriptions with revocation. Avoid publication of private service relationships. Preserve encrypted exports when switching providers.

## Resource economics

A private self-hosted node has no storage lease or byte quota. Operational record and history limits still apply. Hosted lease terms apply only to tenants using metered storage. Basic discovery and verification require no token. An operator can lease prepaid capacity for renewable terms through x402 v2 using a shielded ZEC receiver, an exact price and a quote bound to the tenant and provider. Settle once per lease term. An early renewal extends the existing term. After lapse a new payment starts a fresh term. Expiry returns capacity to the free allowance while preserving reads and deletion. Delegation is revocable, price-bound, cycle-limited and time-limited. Each renewal needs its own invoice and payment, authorized by a wallet outside the node. Ordinary record operations enforce that allowance locally without a blockchain transaction. Never credit from the payer's transaction ID alone. Enforce unique invoice receivers, canonical chain evidence, confirmation depth, expiry, replay protection and atomic exactly-once allocation. Keep quote metadata off chain. Never require an encrypted memo to route a payment. Do not fall back to transparent transfers or custodial facilitators.

Tachyon is a target settlement pool. Activation requires a reviewed chain upgrade, compatible scanning and wallet APIs, verifiable receiver binding, confirmed payment evidence and reorganization tests. A receiver adapter must fail closed on unknown or inactive pools. Until then use the supported Ironwood verifier. Never assume a launch date, final memo semantics, throughput or instantaneous settlement. Test quote bursts, confirmation backlogs and admission limits separately from storage throughput.

## Acceptance

Demonstrate discovery from only a DID through a third routing node, rotation with unchanged lookup address, provider outage, rollback and fork rejection, recovery after restart and trusted bootstrap removal. Have an independently installed phone client scan a pairing invitation from an enrolled desktop. Verify a public descriptor through an untrusted gateway and repeat with a private configuration that discloses no routes to the overlay. Reject a substituted provider key, stale descriptor, conflicting branch and unauthorized requester. Stop the original client, application host and pairing relay. The phone must still authenticate to an independent DWN and restore encrypted records with its own keys. Repeat after [replacing the provider](dwn-replication.md). Test encrypted storage across isolated tenants, quota exhaustion, repeated delivery, cross-tenant denial and independent decryption. Verify actual 402 challenges, pending payments, repeated settlement, unsupported pool rejection and disabled-by-default pricing. Test the browser, local node, packaged desktop and Compose deployment without changing existing private publication choices. Document which checks used controlled peers and chain fixtures. Public network reach, interoperability with other DWN implementations and viral-scale load require separate measured evidence.

## Running a node

From the repository root use one command per deployment. The native and Compose profiles have separate storage. Compose stores node, database and signing state in fresh `-pq` volumes. Preserve earlier test volumes offline. Choose an empty `DATA_DIR` for a new node.

| Command | Result |
| --- | --- |
| `bun run compose:zakura` | Starts the network stack and [a private Zcash mainnet node](zakura.md). Payments remain off. |
| `bun run compose:node` | Starts the database, isolated signer, witness and node with the network overlay. |
| `bun run node` | Builds and starts the native services. Set PORT and ZWEB_LISTEN to avoid collisions with another local stack. |
| `docker compose up --build` | Starts the base node without a peer listener. |

Open **Discovery** in the hosted workspace at <http://localhost:4180/workspace/#/network> to inspect the local peer. The personal wallet uses `/#/network` for **Storage providers**. The network commands default to loopback TCP and QUIC on port 4001. No public bootstrap list ships with the application. To connect two native nodes on one host, start the first with `ZWEB_MODE=server bun run node`. Copy its peer ID and substitute it for PEER_ID below. Use a clean, separate directory for the second node.

```sh
PORT=4181 DATA_DIR="$PWD/.local/second/wallet" \
  ZWEB_MODE=server ZWEB_LISTEN=/ip4/127.0.0.1/tcp/4002 \
  ZWEB_BOOTSTRAP=/ip4/127.0.0.1/tcp/4001/p2p/PEER_ID bun run node
```

In the first node’s workspace, select **DID & keys** (`/workspace/#/identity`), **Publish mirror**, then **Announce to network**. Approve each action with your passkey and enrolled browser signing key. In the second node’s workspace, open **Discovery** (`/workspace/#/network`) and resolve the DID. The DID holder need not supply a URL or history. The resolver needs a path into the same overlay and at least one available provider. Verify a saved head or independently witnessed checkpoint before relying on recency.

For a reachable Compose peer, bind ZWEB_BIND_IP to the intended host interface, map ZWEB_PORT for TCP and UDP, and provide reachable IP multiaddresses in ZWEB_EXTERNAL. Keep node administration private. Use multiple independent ZWEB_BOOTSTRAP peers and inspect [transport configuration and budgets](../crates/discovery/README.md). ZWEB_REPLICATE=1 opts a serving node into caching verified public histories it resolves. Neither a named overlay nor a bootstrap list enforces private membership. Use network isolation for a restricted deployment.

## Paying for capacity

A lease grants a byte allowance until a recorded time. A customer with five days left on a 30-day term gets 35 days after a confirmed renewal. Renewing two days after a lapse gives 30 days from settlement. An authorized tenant with an expired lease can still read, export and delete data. Each provider sets and collects its own rate. A multi-provider delivery needs room on each destination.

Follow the [lease configuration](resource-leases.md) and [renewal wallet contract](renew-agent.md). To combine a configured receiver with peer discovery use `docker compose -f compose.yaml -f compose.node.yaml -f compose.zakura.yaml -f compose.zec.yaml up --build`. This needs a synced [Zakura node](zakura.md), viewing key and operator price. Keep spending keys off the provider. Payment never authorizes access to a record or publication of an identity.

The [Tachyon design](https://tachyon.z.cash/book/revisit.html) describes optional opaque payment data committed by the transaction and encrypted at the payment layer. This does not establish a general-purpose wallet memo API. The invoice design needs neither a human memo nor the payer's DID on chain. Track the [protocol roadmap](https://tachyon.z.cash/roadmap/) separately from the availability of production scanning and payment libraries.

## Implementation boundaries

The [hosted application API](dwn.md#api) and [delivery SDK](../packages/dwn/README.md) use explicit provider pins, scoped grants and an acknowledgment threshold. Their session and polling rules apply only to that application. Passing a hosted application drill does not establish portable authorization or automatic cross-device replication. The storage and shielded x402 profiles are project-specific.

Local tests cover controlled peers, replica failover, rotation, two-provider writes and recurring leases with isolated payment fixtures. They establish neither public availability nor settlement on mainnet. The response byte budget covers signed histories and marketplace catalog payloads. Use infrastructure-level traffic controls for total bandwidth.

## Evidence of continued discovery

Run `cargo +1.96.0 test --locked --all-targets --manifest-path crates/discovery/Cargo.toml` on a host with loopback networking. The `rotated_history_survives_publisher_router_and_replica_restart` test waits for automatic refresh of a signed rotation on disk without another user lookup. It stops the publishing node, the original bootstrap node and the replica, then starts just the replica from its own directory without a configured seed. A replacement router and a clean reader resolve the DID without a history, mirror URL or controller-supplied seed. The reader independently verifies the signed bundle and repeats the lookup with the rotated head pinned. Other mesh tests cover conflicting successors, stale histories, withdrawal, saved peers and QUIC. This is single-host evidence. The test's synthetic controller is never a public network identity.

`providers` counts distinct remote libp2p peer IDs that supplied a verified compatible history in this lookup. `headProviders` counts only replies containing the selected version. Neither counts a local copy. A zero head count means that this result comes from local storage, even if multiple remote replies were valid but older. Peer IDs are not evidence of different operators. Freshness remains unknown. Require separate witness evidence before trusting recency.

A local wallet ownership marker prevents a replica from being served after a crash during transfer to wallet publication. When reducing a nonzero replication budget, first review the retained public histories and quarantines. A node refuses startup when stored ordinary replicas exceed that budget rather than silently choosing an arbitrary subset. Back up the complete history directory before removing data. Never clear conflict evidence to regain capacity.

Each overlay remembers at most 32 recently identified peers. The preferred address is an endpoint the node successfully dialed. An inbound peer's self-reported address is an untested fallback. Restarting during an outage retains remembered addresses for missing peers. Changed addresses are flushed every two seconds and on clean shutdown. The wallet warns if the latest peer address save failed. Isolated peers retry through the current saved addresses and configured seeds with a delay starting at 10 seconds and doubling up to five minutes.

For deployed nodes use the [independent route drill](../crates/discovery/README.md#operator-drill-for-an-exact-published-head). A controlled deployment should archive the authenticated controller pin, separate operator attestations and failure timeline alongside the cold client reports. A counted response demonstrates that one peer returned the chain then, without proving durable retention or a separate administrative domain.
