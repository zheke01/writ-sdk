# Security policy

Writ is a small crypto core with a thin surface. This file says what it protects against, what it does not, and where to send a problem.

## What Writ stops

- **Prompt injection that tries to make the agent act outside the grant.** The mandate is signed by the user and checked by the service. A model that decides to send money to a new domain produces a request the service refuses with `email.send.recipient_domain`, and the refusal is recorded.
- **Replay.** Every request carries a `nonce` and an `expires`; a reused nonce or an expired request is denied at `sig.nonce` or `sig.expires`.
- **A stolen mandate used by a different key.** The request must be signed by the key the mandate names (`mandate.agent_key`). Holding the mandate alone is not enough, and the mandate is not a bearer token.
- **Post-revocation use.** `verifier.revoke(id)` denies that mandate from the next request onward at `mandate.revoked`.
- **A body swapped after signing.** `content-digest` and `writ-mandate-digest` are covered by the signature, so edited bytes are caught at `sig.content_digest` or `sig.mandate_digest`.
- **Silent history edits.** Receipts are hash-chained and signed by the service. `verifyChain()` names the index where a chain stops verifying.

## What Writ does not stop

- **A compromised user key.** Whoever holds the user's private key can sign any mandate they like. Writ has no recovery path and no key revocation authority.
- **A lying service.** A service can invent receipts, or refuse everything and log it as a deny. Receipts prove what *that* service signed, and nothing more. Signing the deny is the point: the user can see refusals, not just approvals.
- **An agent that was granted too much.** If the mandate allows every recipient in a domain, the agent is allowed to use every recipient in that domain. Scope mistakes are the user's, and Writ makes them visible rather than impossible.
- **Traffic analysis.** Deny rates, timing, request sizes and which services a mandate is presented to are all visible to whoever watches the wire.
- **Denial of service.** Verification is local and cheap, but nothing rate limits an attacker who can reach the endpoint.

## Trust assumptions

Each service is configured with a set of user public keys it accepts (`trustedUserKeys`) and the agent keys it knows (`keyring`). Nothing else is trusted.

The user's key is the root. There is no Writ server in the decision path, no certificate authority, and no directory: if a service does not already hold your public key, it cannot verify your mandate. Distributing those keys is your problem, and that is deliberate.

Clocks are assumed to be roughly correct. A service will reject a request whose `expires` has passed; keep the default window short.

## Reporting a vulnerability

Email **security@example.com** with the version, a description, and a minimal reproduction. This is a placeholder contact for the repository owner; replace it with a monitored address before relying on it. Please do not open a public issue for a vulnerability, and please do not test against systems you do not own.

There is no bug bounty and no PGP key. A plain email is enough.

## Out of scope

Key management is out of scope: no HSM or KMS integration, no rotation, no recovery, no escrow. Multi-tenancy is out of scope: a verifier holds one keyring and one counters state, and sharing either across tenants is up to the caller. OAuth flows are out of scope: Writ does not do token exchange, refresh, or delegation chaining, and the mandate is not an OAuth grant. Persisting `verifier.state` across processes and deployments is also out of scope, though the state object is plain data and easy to store.

## Reviews and status

Version 0.1.0, 35 tests. The crypto core has had a fresh-context self-review. It has not had an independent third-party security audit, and it has not been through production traffic. Treat it as a working design with a tested core, not as audited cryptography.
