# Console integration

The entry point in [main.tsx](src/main.tsx) owns the authenticated wallet, selected organization and hash route. [session.ts](src/session.ts) sends same-origin requests and invokes the browser authenticator. [The service](../../backend/) derives the actor from an HTTP-only session cookie and binds a fresh passkey assertion to the exact command. Actor switches and simulated time advances are unavailable.

An organization page receives `state`, `send`, `navigate` and `book`. Use the [live projection](../../packages/kernel/live.ts) for presentation. The complete signed book is for evidence inspection and export. All current members can read their organization’s history. Personal credentials remain separate.

- Use `navigate('cases', caseId)` for a detail route. A change to the identifier may leave the component mounted.
- Use `command(path,input)` for approved membership and credential actions. Pass the precise reviewed input. The server consumes each approval transactionally.
- Domain commands use `send` with the corresponding module prefix. Capture the returned projection for dependent work. Show validation failures, and let the participant review changed evidence before retrying a stale command.
- Use the shared controls and typography from [base.css](src/base.css), scope additional rules to the page and check the 375px viewport. Run `bun run typecheck` and `bun run e2e` from the root.

The session retains a fingerprint, sequence and head per saved realm in browser storage. A conflicting history requires investigation. The browser cannot detect server replacement on first contact, a different realm identifier, or deletion of that storage. Keep signed exports and independent receipts outside the browser.
