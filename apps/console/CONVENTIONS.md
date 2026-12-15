# Console integration

[main.tsx](src/main.tsx) selects the client by pathname. Use `/` for the local wallet and `/workspace/` for hosted applications. Keep the pathname in links, including deep links such as `/workspace/#/market`. The same hash can have different meanings in the two clients. Routes separate application behavior. Code served from the same origin can still access the same browser storage.

## Local wallet

[LocalWallet.tsx](src/LocalWallet.tsx) owns the unlocked profile and the identity, devices, private storage and provider screens. Follow the [DID wallet contract](../../docs/did-wallet.md). Creation, unlock, inspection and local files must work offline once the app is available. Cache only static wallet assets. Never probe for a hosted session, use a workspace account as a DID or infer a trusted provider from the client origin.

- Keep passkey verification and protected keys in the [local vault](src/local-vault.ts). A local passkey authorizes use of this profile. Network operations require the independent device signer. Locking ends access to the unlocked keys.
- Pair across origins with a short-lived private invitation and explicit administrator approval. Treat QR data as untrusted input. Never put invitations or secrets in a URL, log or public directory. Verify the comparison number, grant and signed history. Never transfer an existing signer, controller or successor secret during pairing.
- Verify provider authorization, origin, independent key pin and signed receipts before reporting success. Use the [DWN client](../../packages/wallet/provider.ts) with credentials omitted. Keep private discovery inside encrypted pairing. Public discovery requires explicit consent and discloses the published identifiers and endpoints.
- Distinguish local completion from successful replication. Show unreachable providers and pending revocations. Removing a device cannot erase copies it already has. A provider can enforce only signed changes it has received.

## Hosted workspace

[HostedWorkspace.tsx](src/HostedWorkspace.tsx) owns the authenticated application account, selected organization and workspace hash route. [session.ts](src/session.ts) sends same-origin requests and invokes the browser authenticator. [The service](../../backend/) derives the actor from an HTTP-only session cookie and binds a fresh passkey assertion to the exact command. Keep organization and issuer requests on this path. Actor switches and simulated time advances are unavailable.

An organization page receives `state`, `send`, `navigate` and `book`. Use the [live projection](../../packages/kernel/live.ts) for presentation. The complete signed book is for evidence inspection and export. All current members can read their organization’s history. Personal credentials remain separate.

- Use `navigate('cases', caseId)` for a detail route. A change to the identifier may leave the component mounted.
- Use `command(path,input)` for approved membership and credential actions. Pass the precise reviewed input. The server consumes each approval transactionally.
- Domain commands use `send` with the corresponding module prefix. Capture the returned projection for dependent work. Show validation failures, and let the participant review changed evidence before retrying a stale command.

The session retains a fingerprint, sequence and head per saved realm in browser storage. A conflicting history requires investigation. The browser cannot detect server replacement on first contact, a different realm identifier, or deletion of that storage. Keep signed exports and independent receipts outside the browser.

## Shared interface checks

Use the controls and typography from [base.css](src/base.css), scope additional rules to the page and check the 375px viewport. Run `bun run typecheck` and `bun run e2e` from the root. Exercise local wallets in separate profiles at distinct origins and verify workspace access independently.
