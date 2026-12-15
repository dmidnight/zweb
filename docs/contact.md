# Evidence of channel receipt

A receipt credential attests that a passkey-authorized applicant returned a code delivered to a committed destination at a specific time. Forwarding, a shared inbox or a compromised provider can also give access to that code. Do not infer residency, legal identity, exclusive control or ongoing access. Require independent delegated authorization before letting an agent act.

## Delivery adapter

Delivery is disabled by default. Set `ZWEB_CONTACT_ADAPTER` on the workspace process to an absolute executable path. For containers mount the executable and its private configuration read-only, accessible to the workspace service account. Use an operator-controlled directory and a regular executable file without set-ID bits or group or world write permissions. Do not use a symlink. The configured flag checks the file, not provider health.

The Rust node executes the adapter directly with no arguments and a cleared environment except for `PATH=/usr/bin:/bin`. Use an absolute interpreter if needed. Standard input carries one UTF-8 JSON line. Standard output and error are discarded. Here is an illustrative payload.

```json
{"version":1,"id":"e11c8f91-fdb9-4e7d-af03-c5bc935ea6fd","channel":"EmailReceipt","address":"person@example.org","code":"01234567","expiresAt":"2026-12-15T12:10:00.000Z"}
```

Implement a fixed mapping from each channel to the provider's authenticated send API. Reject unsupported channels. Never accept arbitrary templates, URLs or command arguments from an applicant. Use the challenge ID as the provider idempotency key and include the eight-character code and expiration in a fixed, clearly attributed verification message. Exit zero only when the provider accepts delivery. Timeout is ten seconds. Do not fork background workers. Suppress sensitive logs and enforce provider-side consent, opt-out, country, destination, cost and abuse limits. The adapter runs as trusted operator code. Environment clearing does not sandbox it.

| Type | Address input | Code lifetime |
| --- | --- | --- |
| EmailReceipt | One ASCII mailbox with an ordinary dot-separated domain | 10 minutes |
| SmsReceipt | International + followed by 8–15 digits | 10 minutes |
| WhatsAppReceipt | International + followed by 8–15 digits | 10 minutes |
| PostalReceipt | One line of 8–300 characters and at most 512 UTF-8 bytes, including country | 21 days |

These are initial format checks. The adapter must reject undeliverable formats for its region and provider. A reservation consumes the rate budget even on a timeout or delivery error. Failed or uncertain sends cannot be confirmed. A new send supersedes earlier codes for that application. Check the original provider request before resending. Node limits apply over rolling windows of one send per minute and twelve per day per account, three per day per normalized destination, twelve per minute and 256 per day per source network address, and forty per minute globally. The history has an 8192-row ceiling. Shared proxies can share a budget. Alias addresses and alternative spellings can evade destination throttling. Keep provider limits independent.

## Holder and verifier contract

1. Apply for the exact receipt offer. With a fresh passkey approval POST `{applicationId,address}` to `/api/market/contact/start`. Retain the returned `opening` privately alongside the exact input string. The node returns the opening once. Losing it prevents later disclosure of that specific address.
2. Approve `{applicationId,code}` at `/api/market/contact/confirm` using a string of eight decimal digits, including leading zeros. Five incorrect attempts lock the challenge. Successful confirmation atomically consumes the code and records eligibility. Claim the credential through the ordinary marketplace flow.
3. Verify the issuer signature, signed channel, subject binding, trust policy, credential expiry and revocation. Check the signed `verifiedAt` against the policy's freshness window. The `challengeExpiresAt` timestamp only governs entry of the original code. For disclosure of a particular address, obtain the holder's consent and the opening over a private authenticated channel. Given the verified evidence and exact address, compute the following in Bun.

```ts
function matchesAddress(
  evidence: { channel: string, commitment: string },
  address: string, opening: string
): boolean {
  const encoded = JSON.stringify(["zweb.contact.v1", evidence.channel, address, opening])
  return evidence.commitment === "sha256:" + new Bun.CryptoHasher("sha256").update(encoded).digest("hex")
}
```

No case folding, whitespace changes or Unicode normalization applies to this digest. The opening is 32 random bytes encoded as unpadded base64url. A verifier without the opening can rely only on the channel attestation. Disclosing the opening enables guesses of the committed address. This disclosure is not a zero-knowledge presentation.

The workspace node and adapter see the destination and code during delivery. Challenge state stores keyed digests for rate limiting and code checks, a randomized commitment and operational metadata. Never include an opening, destination or code in public catalogs, logs or agent prompts. Protect the encrypted database and backups, including approval digests which may permit dictionary guesses. Expired challenge rows are pruned during subsequent reservations.

## Bundled provider adapter

[scripts/deliver-contact.ts](../scripts/deliver-contact.ts) is an opt-in Bun executable. Enabling it can incur real provider charges and communicate with real recipients. Use `bun test scripts/deliver-contact.test.ts` to exercise the requests without network activity. No credentials or external account are needed for these tests.

Provision only channels the operator agrees to deliver. The configuration is a JSON object with one key per enabled channel. Each value must contain exactly the named fields in the table. Store credentials in an owner-only regular file outside the repository, outside image builds and backup sync. Default path is `/etc/zweb/contact.json`. The executable checks ownership by the runtime user, no symlink, one link, mode 0400 or 0600 and a maximum of 8192 bytes. A native operator wrapper can supply `--config /absolute/private/path.json`.

| Key | Provider configuration |
| --- | --- |
| EmailReceipt | [Resend send email](https://resend.com/docs/api-reference/emails/send-email) uses `from` (verified sender mailbox) and `key` (sending API key). |
| SmsReceipt | [Twilio Messages](https://www.twilio.com/docs/messaging/api/message-resource) uses `account` (AC SID), `key` (SK API key SID), `secret` (API key secret), `from` (approved E.164 number) and `prefixes` (array of allowed destination prefixes, for example `["+1415"]`). |
| WhatsAppReceipt | Same Twilio fields plus `template` (HX content SID). Configure a WhatsApp sender using the bare E.164 number and an [approved template](https://www.twilio.com/docs/whatsapp/tutorial/send-whatsapp-notification-messages-templates) with variable 1 for the code and a ten-minute expiration notice. |
| PostalReceipt | [Lob Letters](https://docs.lob.com/#tag/Letters/operation/letter_create) uses `key` (live secret), `from` (US return address ID starting with adr_), and `template` (private letter template ID starting with tmpl_). Include merge variables `code` and `expiresAt` inside the sealed letter away from envelope windows. Keep the template locked down. |

For postal delivery use exactly five comma-separated fields, for example `1 Main St Apt 3, Tampa, FL, 33602, US`. This adapter supports ASCII US addresses only. Letters are addressed to Current Resident. Confirm sender registration, recipient consent and channel-specific rate, geographic and spend restrictions with the providers before publication. A configured adapter does not guarantee every channel is provisioned. List only enabled types.

Resend and Lob receive the reservation ID as the idempotency key. Twilio receives a single send attempt. The adapter does not automatically retry any ambiguous request. Reconcile provider records before initiating another attempt. Providers can retain message content and destination details.

For a native binary run the following from the repository with a trusted, existing installation directory.

```sh
bun build --compile scripts/deliver-contact.ts --outfile /opt/zweb/deliver-contact
ZWEB_CONTACT_ADAPTER=/opt/zweb/deliver-contact bun run node
```

For Docker build a Linux binary matching the container architecture with Bun's `--target=bun-linux-arm64` or `--target=bun-linux-x64` option. Protect the executable with mode 0755 and a trusted parent directory. Supply a separate local Compose override with absolute host paths. The config must be readable only by UID 1000 inside the container. If host mappings prevent that, provision the file into a private Linux volume with correct ownership. Never relax the permission check.

```yaml
services:
  web:
    environment:
      ZWEB_CONTACT_ADAPTER: /usr/local/bin/deliver-contact
    volumes:
      - /opt/zweb/deliver-contact:/usr/local/bin/deliver-contact:ro
      - /etc/zweb/contact.json:/etc/zweb/contact.json:ro
```

Apply this override after `compose.yaml` and the selected node and payment overlays. Avoid sending any test message to a real recipient. Mock transport checks cover request construction and local failure handling. Provider account activation, message acceptance, physical delivery and billable behavior require separate operator validation.
