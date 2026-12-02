# Writ SDK surface + playground — drop-in notes

Built 2026-12-02. Applies onto the code candidate `c15d994` (or any tree that already has
`src/canon.js`, `src/keys.js`, `src/sig.js`, `src/mandate.js`, `src/policy.js`).

## Additive (no conflicts, copy as-is)

    playground/index.html      the page
    playground/serve.js        node:http server, port 4010, exports createHandler()
    playground/state.js        one session: real keys, real signed requests, real receipts
    src/receipts.js            hash-chained receipts: appendReceipt, verifyChain
    src/verifier.js            the composed check: createVerifier(...).check(...)
    test/verifier.test.js      8 tests, the seven playground attempts + the chain tamper
    examples/protect-your-api.js   ~50 lines, runs on 4001, prints every decision
    examples/agent-client.js       ~20 lines, signs and sends, --outside for the deny
    LICENSE                    Apache-2.0, canonical text
    SECURITY.md                threat model, trust assumptions, reporting
    docs/playground.png        screenshot used by the README

## Modified (merge by hand, both are small)

- `src/keys.js` — `rawPublic()` now accepts a private key object too (it was
  `TypeError: options.type is invalid` when handed a private key). Behaviour for public keys is
  unchanged; `test/sig.test.js` and `test/policy.test.js` still pass untouched.
- `src/index.js` — replaced with the public surface. All previous exports kept, plus
  `signedFetch`, `createVerifier`, `verifyChain`, `freshState`, `requestDigest`, `receiptHash`,
  `appendReceipt`, `GENESIS`. If `c15d994` has its own `src/index.js`, keep that one and copy the
  export lines from this one instead.
- `README.md` — rewritten top (pitch, screenshot, install, 30-second quickstart, playground).
  The old material is not deleted; if `c15d994`'s README is longer, keep its lower half and use
  only the section order from this file.
- `package.json` — added `main`, `exports`, `files`, `engines`, `license`, and scripts
  `playground`, `example:api`, `example:agent`. Removed the dead `keys` and `start` scripts.
  Keep whatever dependency list `c15d994` has.

## Deliberately not done

- No hosted deployment (excluded by decision): the playground is local, `node playground/serve.js`.
  If `/playground` must be reachable by judges on the shared machine, mount `createHandler()` in
  the existing app on port 4000 — the comment at the top of `serve.js` shows the two lines.
- No npm publish, no TypeScript port, no additional scenarios.
- `examples/.keys.json` is not in this archive; both examples write it on first run and
  `.gitignore` already covers it.

## What was checked, on this machine

- `npm test` — 35 tests, 35 pass, 0 fail (27 existing + 8 new).
- Playground driven in headless Chromium over CDP at 1280px: all seven verdicts, the receipt
  chain verifying at 6 receipts, the tamper failing at the edited receipt with the real chain
  still intact afterwards, and the no-rules path writing no receipt. Full-page screenshot in
  `docs/playground.png`.
- `node examples/protect-your-api.js` + `node examples/agent-client.js` → `200` with a receipt;
  `--outside` → `403 clause email.send.recipient_domain`.
- Zero non-local network requests from the page (checked via `performance.getEntriesByType`).

## Known cosmetic limit

The rule card says "until Friday" (your sentence) while the mandate's `not_after` is capped at
24h by the schema. The card shows the real `expires` value under it and a note underneath now
says which one is the honest date. No claim on the page depends on the longer reading.
