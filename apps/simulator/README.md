# Northstar Works simulator

From the installed repository root, run `bun apps/simulator/index.ts`. The exercise uses a private in-memory workspace with a clock starting at noon UTC on December 14, 2026. It needs no server, provider accounts or network access.

The simulator attempts an agent release approval, checks that the kernel rejects it without changing history, and lets an owner authorize the release. It then replaces a permit drawing, checks that the old inspection loses effect while payment survives, and records a fresh inspection and decision. Two agents and a build runner share a mission with independent human review. A treasury request ends with a simulated receipt and release of unused funds.

All actors, evidence, costs and outcomes are synthetic. No deployment, model call or payment occurs. Rejections are local assertions. Only accepted commands and genesis appear in the signed history.

## Keep a receipt

Run `bun apps/simulator/index.ts --out exercise.json` to create a new file. The simulator exits with a nonzero status if a check fails or the file already exists. Retain the printed signer fingerprint and head separately. To check the file later, substitute the two printed values in this command.

```sh
bun apps/verifier/index.ts exercise.json "$FINGERPRINT" --head "$HEAD"
```

Each run creates a fresh ephemeral realm key and discards the private key on exit. The standalone verifier checks integrity against the supplied receipt. It cannot authenticate individual people or establish that any external work happened.
