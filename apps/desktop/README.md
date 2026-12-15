# Zweb desktop for macOS

Run `bun run desktop` from the repository root. The launcher uses an installed Chrome, Brave, Edge or Chromium application in `/Applications`. It opens the console in an app window with its own browser profile and supports the browser's normal WebAuthn prompt. Use **Quit** in that profile to end the desktop session. Some browsers stay open after their last window closes.

## First use

**New wallet.** Enter your display name and choose **Create wallet**. The wallet asks for a built-in passkey by default. On a supported Mac, approve the browser prompt with Touch ID or your screen lock. If the browser cannot create one, check your Mac’s screen lock and passkey provider settings. To enroll with an external authenticator, select **Use a phone or security key instead** before creating the wallet.

**Wallet created in a browser.** Leave that wallet service running. Open the app on the same Mac for localhost, or [select the same HTTPS origin](#connect-to-an-https-wallet) for a remote service. In the signed-in browser, choose **Passkeys → Set up another device**. In the app, choose **Link this device** and follow the [linking steps](../../docs/wallet-recovery.md#link-another-device). Enter the comparison number shown in the app back in the browser and approve. The app creates its own passkey and signing key. Both profiles can sign in and open the same files.

**Returning to this profile.** Choose **Sign in with passkey** when a local signing key is present. A synced passkey alone cannot restore the profile. Keep a second physical device enrolled where possible. Two profiles on one Mac are vulnerable to loss of that Mac. The [optional kit](../../docs/wallet-recovery.md#prepare-a-kit) can replace all passkeys if every profile is lost.

## Connect to an HTTPS wallet

If the wallet runs on a trusted HTTPS service, use its exact origin each time you launch the app. Replace the example below with your server’s lowercase DNS name. Include a nonstandard port when applicable. Omit any credentials, path, trailing slash, query or fragment.

```sh
ZWEB_DESKTOP_ORIGIN=https://wallet.example.org bun run desktop
```

To launch a packaged build from the repository root, use

```sh
ZWEB_DESKTOP_ORIGIN=https://wallet.example.org apps/desktop/dist/Zweb.app/Contents/MacOS/Zweb
```

The launcher requires a trusted TLS certificate, a Zweb wallet response from `/api/health`, a ready response from `/api/ready` and HTML at `/`. It stops on failure or redirect. Each origin has a separate profile. Changing the origin cannot migrate an account or its keys. Without this setting the launcher uses localhost, which always refers to the current Mac.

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
* The desktop's private SQLite database is separate from Compose PostgreSQL and the browser launcher's SQLite database. To keep using a wallet enrolled on Compose, keep that deployment running. Switching databases at the same address will not move the account. The desktop browser profile has its own session cookies and device keys.
* Use `PORT` to select a different local service. A changed port creates a new browser profile. The default data directory is `~/Library/Application Support/Zweb Desktop`. A private absolute path in `WEB5_DESKTOP_HOME` selects a different profile and local data directory. Keep the whole directory private. Preserve the signer and witness stores with the wallet.
* Only use the desktop on a trusted host. Verify the origin before linking. Health checks cannot establish the integrity of the code served by a wallet operator. No RPC credentials, viewing keys or environment secrets are passed to the browser by the launcher.

After packaging, `bun run apps/desktop/check-window.ts` briefly opens a separate test profile and checks that the browser reports a built-in user-verifying authenticator on localhost. It uses a disposable loopback page, never requests a passkey and closes the window automatically. With the console and debug server built, use `bun --no-env-file scripts/link-e2e.ts --mac` to test linking with the app window and `bun run test:recovery` for registration and kit recovery. Both use virtual authenticators. Verify the actual passkey prompt on the intended Mac separately.
