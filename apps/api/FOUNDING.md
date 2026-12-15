# Joint founding

Open **My wallet → Found together → New proposal**. Enter the organization name, mission and any appendix. The creator occupies one board seat. At this point there is no operational organization. Invitations are single-use bearer codes. Give one to each intended founder using a private channel. Each participant signs in separately and chooses **Joint founding → Join founding**.

## Choose a roster

- Use at least two board seats and one independent publisher. Prefer three board seats or more. Recusing an outgoing director leaves too few independent votes with a two-person board unless a separate recovery route exists.
- Board seats carry owner, director and steward authority. The publisher also serves as registrar. Participants see the complete proposed assignments before signing.
- For separate board and executive voting, select the executive group at creation and invite at least two executive wallets. Each seat has weight one. The initial rules require 66 percent quorum and affirmative votes representing 66 percent of eligible weight with at least two independent approving controllers. Votes from different chambers are never pooled. Both chambers approve paired constitutional and procedure changes. The board alone may replace the entire executive slate after the successors accept. The predecessor publication delay starts at 24 hours.
- For fallback quorum, enroll at least two backup reviewers and two backup voters in separate wallets. Review the recovery rules before relying on these appointments.

Each signature covers the agreement digest and organization ID. The packet includes the roster, rules, change procedure digest, mandate, appendix, revision, nonce and expiry. The proposal expires after 14 days and individual invitations expire after 24 hours. Joining a seat, changing terms, removing a participant or withdrawing consent creates a new revision and clears every previous consent. A revision of terms also revokes outstanding invitations. All participants must sign the current agreement. Distinct wallet IDs and signing keys are enforced. They cannot prove that separate humans control those wallets. Verify the founders and any authority they represent independently.

Any consenting participant can activate. The journal serializes withdrawal and activation. A staged genesis locks its exact terms during witness publication. Resume an interrupted activation to finish that same genesis. After activation, creator privileges expire and only appointed offices confer authority. Use the governance process to transfer an office before removing a protected member. Founding records do not establish legal incorporation.

## Tests and evidence

Run `cargo test --manifest-path backend/Cargo.toml founding` for Rust founding packet checks. Install Playwright Chromium with `bunx playwright install chromium`, then run `bun scripts/founding-e2e.ts` for a three-wallet ceremony on an isolated Rust service. The test pins the wallet session key fingerprints before the proposal, checks the signed genesis against those bindings and replays the journal. Use `--compose` to exercise isolated PostgreSQL persistence across an API restart with the external signer and witness. The test owns and removes its temporary stack. Obtain independent key fingerprints and witness pins for real deployments.
