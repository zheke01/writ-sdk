// The verifier: one function that turns a signed request plus a signed mandate
// into allow or deny. No network call, no model, no Writ server. Local state
// only: seen nonces, revoked mandates, counters.
//
// Check order (first failure wins, and it is the one reported):
//   1. signature verifies for the key the request names
//   2. that key is the one the mandate names      (not your assistant)
//   3. mandate is signed by a trusted user key
//   4. mandate not expired, not revoked
//   5. nonce unseen, request not expired          (replay)
//   6. covered header digests match the actual bytes
//   7. action / location / constraints            (the policy itself)
//   8. counters, then commit
//
// Every decision — allow and deny — produces a signed receipt in the chain.

import crypto from 'node:crypto';
import { contentDigest, verifyRequest } from './sig.js';
import { mandateDigest, verifyMandate } from './mandate.js';
import { evaluate } from './policy.js';
import { publicFromRaw, rawPublic } from './keys.js';
import { appendReceipt, verifyChain } from './receipts.js';

export const freshState = () => ({
  seenNonces: new Set(),
  revoked: new Set(),
  counters: { total: {}, perSubject: {} },
  chain: [],
});

const digestOf = (body) => crypto.createHash('sha256').update(body).digest('hex');

export const requestDigest = (method, url, headers, body) =>
  digestOf(`${method.toUpperCase()} ${url}\n${headers['content-digest']}\n${headers['writ-mandate-digest']}\n${digestOf(body)}`);

/**
 * @param {object} opts
 * @param {Map<string,string>|object} opts.keyring  keyid -> raw base64url public key
 * @param {string[]} opts.trustedUserKeys           raw base64url user keys this service trusts
 * @param {KeyObject} opts.serviceKey               Ed25519 private key of this service
 * @param {object} [opts.state]                     persist across calls (see freshState)
 * @param {string} [opts.service]                   name written into receipts
 * @param {() => Date} [opts.now]
 */
export function createVerifier(opts) {
  const {
    keyring = {},
    trustedUserKeys = [],
    serviceKey,
    state: given,
    service = 'writ',
    now = () => new Date(),
  } = opts;

  if (!serviceKey) throw new Error('createVerifier: serviceKey is required');
  const state = given ?? freshState();
  const serviceKeyRaw = rawPublic(serviceKey);
  // keyring values may be raw base64url public keys (what a service publishes)
  // or KeyObjects; both resolve to a KeyObject here.
  const lookup = (kid) => {
    const v = keyring instanceof Map ? keyring.get(kid) : keyring[kid];
    if (!v) return null;
    return typeof v === 'string' ? publicFromRaw(v) : v;
  };

  /**
   * @param {object} input
   * @param {string} input.method
   * @param {string} input.url
   * @param {object} input.headers   signature-input, signature, content-digest, writ-mandate-digest
   * @param {Buffer|string} input.body
   * @param {{mandate:object, sig:string}} input.signedMandate
   * @param {{type:string, action:string, location:string, recipient?:string}} input.request
   */
  function check(input) {
    const { method, url, headers = {}, body = '', signedMandate, request } = input;
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body ?? '');
    const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
    const at = now();
    const ts = at.toISOString();
    let clause = null;
    let reason = null;
    let params = {};

    const fail = (c, r) => {
      clause = c;
      reason = `clause ${c}: ${r}`;
      return false;
    };

    let allow = true;

    // 1. signature verifies for the key the request names
    const kid = /keyid="([^"]*)"/.exec(h['signature-input'] ?? '')?.[1];
    if (!h['signature-input'] || !h.signature) {
      allow = fail('sig.missing', 'request is not signed');
    } else if (!kid) {
      allow = fail('sig.keyid', 'signature names no key');
    } else if (!lookup(kid)) {
      allow = fail(
        'sig.keyid',
        signedMandate?.mandate?.agent_key && kid !== signedMandate.mandate.agent_key
          ? `signing key "${kid}" is not the key this mandate names ("${signedMandate.mandate.agent_key}")`
          : `signing key "${kid}" is not a key this service knows`,
      );
    } else {
      const r = verifyRequest({ method, url, headers: h, publicKey: lookup(kid) });
      params = r.params ?? {};
      if (!r.ok) allow = fail('sig.invalid', r.reason);
    }

    // 2. that key is the one the mandate names
    const mandate = signedMandate?.mandate;
    if (allow && kid !== mandate?.agent_key)
      allow = fail('mandate.agent_key', `signed by "${kid}", but this mandate names "${mandate?.agent_key}"`);

    // 3. mandate is signed by a trusted user key
    if (allow) {
      const trusted = trustedUserKeys.find((k) => k === mandate?.issuer_key);
      if (!trusted) allow = fail('mandate.issuer', 'mandate issuer is not a key this service trusts');
      else {
        const m = verifyMandate(signedMandate, trusted);
        if (!m.ok) allow = fail(m.reason?.startsWith('clause') ? 'mandate.schema' : 'mandate.signature', m.reason);
      }
    }

    // 4. revoked
    if (allow && state.revoked.has(mandate.id))
      allow = fail('mandate.revoked', `mandate ${mandate.id} was revoked by its issuer`);

    // 5. replay and freshness
    if (allow) {
      if (params.expires !== undefined && !(Number(params.expires) * 1000 > at.getTime()))
        allow = fail('sig.expires', 'request signature expired');
      else if (params.nonce !== undefined && state.seenNonces.has(params.nonce))
        allow = fail('sig.nonce', 'this exact request was already used');
    }

    // 6. the bytes are the bytes that were signed
    if (allow) {
      if (h['content-digest'] !== contentDigest(buf))
        allow = fail('sig.content_digest', 'body does not match its digest');
      else if (h['writ-mandate-digest'] !== mandateDigest(signedMandate))
        allow = fail('sig.mandate_digest', 'mandate does not match its digest');
    }

    // 7. policy
    if (allow) {
      const d = evaluate(mandate, request ?? {}, state.counters, at);
      if (!d.allow) allow = fail(d.clause, d.reason.replace(/^clause [^:]+: /, ''));
    }

    // 8. commit
    if (allow) {
      const d = mandate.authorization_details.find((x) => x.type === request.type);
      const key = `${mandate.id}:${d.type}`;
      state.counters.total[key] = (state.counters.total[key] ?? 0) + 1;
      if (request.recipient)
        state.counters.perSubject[`${key}:${request.recipient.toLowerCase()}`] =
          (state.counters.perSubject[`${key}:${request.recipient.toLowerCase()}`] ?? 0) + 1;
      if (params.nonce !== undefined) state.seenNonces.add(params.nonce);
    }

    const receipt = appendReceipt(
      state.chain,
      {
        ts,
        service,
        mandate_digest: signedMandate ? mandateDigest(signedMandate) : null,
        request_digest: requestDigest(method, url, h, buf),
        decision: allow ? 'ALLOW' : 'DENY',
        clause,
        reason,
        service_key: serviceKeyRaw,
      },
      serviceKey,
    );
    state.chain.push(receipt);

    return { allow, clause, reason, receipt, seq: receipt.seq };
  }

  return {
    check,
    state,
    serviceKeyRaw,
    verifyReceipts: () => verifyChain(state.chain, serviceKeyRaw),
    receipts: () => state.chain,
    revoke: (mandateId) => {
      state.revoked.add(mandateId);
      return state.revoked.has(mandateId);
    },
    reset: () => {
      Object.assign(state, freshState());
      return state;
    },
  };
}
