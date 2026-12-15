# Zweb desktop for macOS

Run `bun run desktop` from a checkout with the locked Bun dependencies installed, or open a [packaged application](#package-a-local-application). The Mac launcher opens an isolated app window using Chrome, Brave, Edge or Chromium installed in `/Applications`. Use **Quit** in that profile to end the session. Some browsers stay open after closing the last window.

The wallet runs from static files on this Mac. Creating an identity, unlocking it and opening local records work without a running node, workspace account or internet connection. The launcher serves the client at `http://localhost:4280` so the browser can use persistent storage and WebAuthn. This listener has no identity, storage, relay or login API. It closes with the app.

## First use

**Create a new DID.** Enter a display name and choose **Create wallet**. Approve the built-in passkey prompt with Touch ID or the Mac screen lock. Check the Mac’s screen lock and passkey provider settings if the browser cannot create one. Use **DID & keys** to check your identifier and **Devices** to enroll another device while you still have access.

**Use a DID from another device.** Select **Devices → Show pairing QR** on the enrolled device. Choose **Link this device** on the new one. Scan the QR or paste the invitation, check the DID and compare the information shown on both devices. Review the requested rights before approving. Follow the [pairing instructions](../../docs/wallet-recovery.md#link-another-device) for verification and recovery limits. A synced passkey alone cannot recreate the local keys.

The devices can run different clients at different origins. Pairing requires a relay both devices can reach. The suggested `http://localhost:4180` is useful with a running node and two profiles on one Mac. Choose a reachable HTTPS relay to pair a Mac and a phone. On a phone, `localhost` refers to the phone. Choose storage providers independently. Enroll a second physical device for protection against loss of the first.

**Return to this device.** Choose **Unlock wallet**. Keep the browser profile, desktop home and wallet port unchanged. If you previously used a workspace account, use [workspace mode](#open-an-existing-local-workspace) to access it.

## Open an existing local workspace

```sh
bun run desktop --workspace
# Or launch the packaged application
apps/desktop/dist/Zweb.app/Contents/MacOS/Zweb --workspace
```

This opens `http://localhost:4180/workspace/` using the original workspace profile. The launcher reuses a healthy local service, including Compose. If none is listening, it starts a local workspace with a private SQLite database, signer and witness. On quit it stops only services it started. Compose PostgreSQL, the browser launcher's SQLite database and the desktop SQLite database are separate. Start the deployment containing your existing account before opening it.

The **Hosted workspace** link inside the local wallet opens the suggested node in the current profile. It requires a running node and does not switch to an existing desktop workspace profile. Use `--workspace` for that profile. [Workspace profile linking](../../docs/wallet-recovery.md#link-hosted-workspace-profiles) and workspace recovery kits apply only to that application.

## Connect to an HTTPS workspace

For an existing hosted account, supply its exact origin. Use its lowercase DNS name and any nonstandard port. Omit credentials, path, trailing slash, query and fragment.

```sh
ZWEB_DESKTOP_ORIGIN=https://workspace.example.org bun run desktop
# Or launch the packaged application
ZWEB_DESKTOP_ORIGIN=https://workspace.example.org apps/desktop/dist/Zweb.app/Contents/MacOS/Zweb
```

This setting explicitly opens `/workspace/`. The launcher checks the TLS certificate, Zweb profile at `/api/health`, readiness at `/api/ready` and HTML at `/workspace/`. A failed check or redirect stops launch. Each HTTPS origin has its own profile. Omit the setting to return to the local wallet.

## Package a local application

Install the locked Bun dependencies and Rust toolchain first. Run these commands from the repository root.

```sh
bun run build:desktop
bun run test:desktop
open apps/desktop/dist/Zweb.app
```

The build bundles the static client, Bun launcher and optional Rust workspace executable. A packaged app requires the browser above and can run without a separate Bun or Rust installation. The macOS signature is ad hoc and has no verified publisher identity. External distribution requires a developer signature and notarization.

The packaged smoke test checks isolated startup, port collisions, opt-in SQLite and hosted HTTPS behavior in a disposable home. After packaging, `bun run apps/desktop/check-window.ts` checks whether the browser reports a built-in user-verifying authenticator on localhost. It also creates a disposable DID with a virtual authenticator and verifies that the same DID unlocks after an offline reload without contacting a node. Neither test requests a personal passkey. Verify the actual prompt and cross-device pairing on the intended hardware.

## Storage and trust

* The launcher stores profiles in `~/Library/Application Support/Zweb Desktop`. Set `WEB5_DESKTOP_HOME` to a private absolute path to use a different directory. Keep the entire directory private. Clearing the profile or site data can destroy local key material.
* `ZWEB_DESKTOP_PORT` sets the wallet port and selects its profile, defaulting to `profile-wallet-4280`. The launcher must own both IPv4 and IPv6 loopback listeners. If either is occupied, quit the conflicting process before opening this wallet. Switching to another port opens a different origin and profile.
* `PORT` sets the local node suggestion and selects the local workspace in workspace mode. The default workspace retains `profile-4180` and its private `service` directory. Changing this node setting leaves the local wallet profile alone. Preserve workspace signer and witness stores with the workspace database.
* Use a trusted Mac and browser. Verify the app source before creating or linking a wallet. Service health checks cannot establish the integrity of code a workspace operator serves. The launcher passes a restricted environment to the browser without RPC credentials or viewing keys.
