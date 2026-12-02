# Writ

A signed mandate says what an AI agent may do; every API the agent calls verifies that mandate locally and refuses the rest.

![the Writ playground](docs/playground.png)

The playground: seven ways to try to break a signed rule, every verdict returned by the real verifier.

## Install

```sh
npm install
```

Node 22 or newer. ESM, plain JavaScript, no build step. Writ itself uses only Node built-ins. The one entry in `dependencies` (`@anthropic-ai/sdk`) belongs to the demo app, not to the SDK.

## 30-second quickstart

**Verify in your API.** Five lines of setup, one call per request, locally, with public keys only:

```js
import crypto from 'node:crypto';
import { createVerifier } from 'writ'; // in this repo: '../src/index.js'

const verifier = createVerifier({
  keyring: { [agentKey]: agentKey },        // keyid -> base64url public key
  trustedUserKeys: [userKey],               // the only issuers this service accepts
  serviceKey: crypto.createPrivateKey(servicePem), // signs this service's receipts
  service: 'inbox.example',
});

const d = verifier.check({
  method: req.method,
  url: `http://${req.headers.host}${req.url}`,
  headers: req.headers,          // signature-input, signature, content-digest, writ-mandate-digest
  body,                          // raw bytes, not parsed JSON
  signedMandate,                 // the user's signed grant
  request: { type: 'email.send', action: 'send', location: req.headers.host, recipient: JSON.parse(body).to },
});

res.writeHead(d.allow ? 200 : 403, { 'content-type': 'application/json' });
res.end(JSON.stringify(d.allow ? { receipt: d.receipt } : { clause: d.clause, reason: d.reason }));
```

**Sign in your agent.** The agent signs with its own key. It never talks to Writ, and it cannot widen its own grant:

```js
import { signedFetch } from 'writ'; // in this repo: '../src/index.js'

const res = await signedFetch('http://localhost:4001/send', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ to: 'anna@mycompany.com', text: 'hi' }),
  privateKey: agentPrivateKey,
  keyid: agentPublicKey,
  mandate: signedMandate,       // the user signed this; the agent can only present it
});

console.log(res.status, await res.text());
```

Both blocks are condensed from the files in `examples/`; the first one runs inside your request handler. Two terminals:

```sh
npm run example:api      # serves http://localhost:4001/send, prints the mandate it accepts
npm run example:agent    # 200 + receipt
npm run example:agent -- --outside   # 403, clause email.send.recipient_domain
```

```
200 {"receipt":{"seq":0,...,"decision":"ALLOW","clause":null,...}}
403 {"clause":"email.send.recipient_domain","reason":"clause email.send.recipient_domain: recipient \"helpdesk@secure-login.co\" is outside allowed domain mycompany.com"}
```

The first run writes `examples/.keys.json` (user, agent and service keys plus the signed mandate), so both processes agree on the grant. Keep it; it is your demo identity. Both examples read the same file, and the server re-signs the mandate on every boot so it never starts expired.

## Try the playground

```sh
node playground/serve.js
```

Open http://localhost:4010/playground. Seven ways to try to break a real signed rule — widen the recipient domain, exceed the cap, replay a request, reuse a mandate under a different key, present a revoked mandate, and so on. Every verdict on that page comes from the real verifier, not a mock.

---

## How it works

Three keys, three jobs.

| Key | Held by | Signs |
| --- | --- | --- |
| user | the human | the mandate |
| agent | the agent process | every HTTP request |
| service | the API being called | every receipt |

**1. The mandate.** A sentence of intent becomes a mandate: action, recipient domain, caps, time window. The schema is closed, so extra fields are rejected rather than ignored, and the user signs it.

```json
{
  "id": "demo-1",
  "issuer_key": "<user public key, base64url>",
  "agent_key": "<agent public key, base64url>",
  "issued_at": "2026-12-02T13:02:41.391Z",
  "not_after": "2026-12-02T14:02:41.393Z",
  "authorization_details": [{
    "type": "email.send",
    "actions": ["send"],
    "locations": ["localhost:4001"],
    "constraints": {
      "recipient_domain": "mycompany.com",
      "max_total": 20,
      "max_per_subject": 5,
      "time_window": { "until": "2026-12-02T14:02:41.393Z" }
    }
  }]
}
```

Allowed constraint nouns are exactly `recipient_domain`, `max_total`, `max_per_subject`, `time_window.until`. `not_after` must be within 24 hours of `issued_at`. `max_total` and `max_per_subject` count requests per authorization detail, not money.

**2. The check.** `verifier.check()` runs eight steps and reports the first one that fails. No network call, no model, no Writ server, no callback:

| # | Check | Clause on failure |
| --- | --- | --- |
| 1 | request signature verifies for the key it names | `sig.missing`, `sig.keyid`, `sig.invalid` |
| 2 | that key is the one the mandate names | `mandate.agent_key` |
| 3 | mandate is signed by a trusted user key | `mandate.issuer`, `mandate.schema`, `mandate.signature` |
| 4 | mandate not expired, not revoked | `mandate.revoked` |
| 5 | nonce unseen, request not expired | `sig.expires`, `sig.nonce` |
| 6 | `content-digest` and `writ-mandate-digest` match the bytes | `sig.content_digest`, `sig.mandate_digest` |
| 7 | action, location, recipient domain, window, caps | `email.send.recipient_domain`, `email.send.max_total`, … |
| 8 | counters commit, receipt appended | — |

**3. The receipts.** Every decision, allow and deny, appends a signed receipt: sequence number, timestamp, mandate digest, request digest, decision, the clause that fired, the previous receipt's hash, and the service's Ed25519 signature over its own hash. Edit any byte and `verifyChain()` tells you the index where the chain breaks. That works offline with nothing but the service's public key.

```js
import { verifyChain } from 'writ';
verifyChain(server.receipts(), servicePublicKey); // { ok, index, reason, length }
```

## The wire format

| Header | Content |
| --- | --- |
| `signature-input` | `writ=("@method" "@target-uri" "content-digest" "writ-mandate-digest");created=…;expires=…;nonce="…";keyid="…"` |
| `signature` | `writ=:<base64 Ed25519 signature>:` |
| `content-digest` | `sha-256=:<base64>:` over the raw body |
| `writ-mandate-digest` | `sha-256=:<base64>:` over the canonical signed mandate |

The signature format is RFC 9421-compatible: the same signature base and the same header shape. It is a bounded subset, with fixed covered components and Ed25519 only.

What it is not: not an implementation of RAR, not a token or JWT, not a bearer credential, and not something a CDN validates for you. The mandate is RAR-shaped — `type`, `actions`, `locations`, `constraints` — and the semantics are enforced by the service code that calls `check()`.

## Status and limits

Version 0.1.0. 35 tests (`npm test`). No independent security audit; the review so far is a fresh-context self-review of the crypto core, which is not the same thing. Not published to npm.

Known limits, all of them real:

- **State is per process.** Seen nonces, revocation and counters live in memory (`verifier.state`). Persist or share that state before you run more than one instance.
- **No key management.** Keys are files and PEM strings in the examples. HSM, KMS and rotation are yours to add.
- **Domain matching is exact** on the part after the last `@`. No wildcards, no subdomain matching, no `@` means deny.
- **Caps are request counts**, not currency or byte budgets.
- **Clocks must roughly agree.** Request expiry defaults to 120 seconds; mandate `not_after` is capped at 24 hours.
- **Revocation is local.** Each service keeps its own revoked set; nothing propagates between services.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, the trust assumptions, and how to report a vulnerability.

## License

Apache-2.0. See [LICENSE](LICENSE).
