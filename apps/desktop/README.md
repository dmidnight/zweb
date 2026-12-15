# Zweb desktop for macOS

Run `bun run desktop` from the repository root. The launcher uses an installed Chrome, Brave, Edge or Chromium application in `/Applications`. It opens the console in an app window with its own browser profile and supports the browser's normal WebAuthn prompt. Use **Quit** in that profile to end the desktop session. Some browsers stay open after their last window closes.

## Package a local application

Install the locked Bun dependencies and Rust toolchain first. Run these commands from the repository root.

```sh
bun run build:desktop
bun run test:desktop
open apps/desktop/dist/Zweb.app
```

The build compiles the TypeScript host with Bun, packages the optimized Rust service executable and console assets, and checks the macOS ad hoc signature. The application runs without a separate Bun or Rust installation. It requires the browser above. The local signature has no verified publisher identity. External distribution requires a developer signature and notarization. The smoke check uses a disposable local home, an ephemeral loopback port and the packaged binaries. It does not create a wallet or exercise the passkey prompt.

## Storage and trust

* By default the launcher connects to a healthy Zweb service already listening on localhost port 4180, including a local Compose deployment. Otherwise it starts the packaged server, signer and witness on this Mac. On quit it stops only the services it launched.
* The desktop's private SQLite database is separate from Compose PostgreSQL and the browser launcher's SQLite database. To keep using a wallet enrolled in the desktop profile on Compose, keep that deployment running. The desktop browser profile has its own session cookies and device keys. A passkey synced from another browser cannot open the wallet on its own. To move to the desktop, prepare a recovery kit in the enrolled browser first. Restoring replaces the previous passkeys.
* Use `PORT` to select a different local service. A changed port creates a new browser profile. The default data directory is `~/Library/Application Support/Zweb Desktop`. A private absolute path in `WEB5_DESKTOP_HOME` selects a different profile and local data directory. Keep the whole directory private. Preserve the signer and witness stores with the wallet.
* Only use the desktop on a trusted host. The startup check and loopback origin prevent accidental external redirects. They cannot independently authenticate another service on a compromised computer. No RPC credentials, viewing keys or environment secrets are passed to the browser by the launcher.

After packaging, `bun run apps/desktop/check-window.ts` briefly opens a separate test profile and checks for WebAuthn support in a secure context. It uses a disposable loopback page, never requests a passkey and closes the window automatically.
