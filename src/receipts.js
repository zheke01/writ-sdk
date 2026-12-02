// Hash-chained decision receipts.
//
// Every allow *and* every deny appends one. The chain is what the user keeps:
// it verifies offline with nothing but the service's public key, and any edited
// byte is reported at the receipt where it breaks.
//
// A receipt binds: the previous receipt's hash, the mandate digest, the request
// digest, the decision, the clause that fired, and the service's own signature.

import crypto from 'node:crypto';
import { canon } from './canon.js';
import { publicFromRaw } from './keys.js';

export const GENESIS = '0'.repeat(64);

const BODY = [
  'seq', 'ts', 'service', 'mandate_digest', 'request_digest',
  'decision', 'clause', 'reason', 'prev_hash', 'service_key',
];

// Fixed field order, nulls kept, so canon() hashes the same bytes every time.
const bodyOf = (r) => {
  const o = {};
  for (const f of BODY) o[f] = r[f] === undefined ? null : r[f];
  return o;
};

export const receiptHash = (r) =>
  crypto.createHash('sha256').update(canon(bodyOf(r))).digest('hex');

/**
 * Append one receipt. Returns the new receipt; the caller owns the chain array.
 * @param {object[]} chain  existing receipts
 * @param {object} entry    {service, mandate_digest, request_digest, decision, clause, reason, ts}
 * @param {KeyObject} serviceKey  Ed25519 private key of the deciding service
 */
export function appendReceipt(chain, entry, serviceKey) {
  const prev = chain.length ? chain[chain.length - 1].hash : GENESIS;
  const unsigned = {
    seq: chain.length,
    ts: entry.ts ?? new Date().toISOString(),
    service: entry.service,
    mandate_digest: entry.mandate_digest,
    request_digest: entry.request_digest,
    decision: entry.decision,
    clause: entry.clause ?? null,
    reason: entry.reason ?? null,
    prev_hash: prev,
    service_key: entry.service_key,
  };
  const hash = receiptHash(unsigned);
  const sig = crypto.sign(null, Buffer.from(hash), serviceKey).toString('base64');
  return { ...unsigned, hash, sig };
}

/**
 * Verify a chain from genesis. Returns the index of the first broken receipt.
 * @param {object[]} chain
 * @param {string} [expectedServiceRaw]  base64url public key the service must be
 */
export function verifyChain(chain, expectedServiceRaw) {
  let prev = GENESIS;
  for (const [i, r] of chain.entries()) {
    const at = (reason) => ({ ok: false, index: i, reason: `receipt ${i}: ${reason}`, length: chain.length });
    if (r.seq !== i) return at(`out of order (seq ${r.seq}, expected ${i})`);
    if (expectedServiceRaw && r.service_key !== expectedServiceRaw)
      return at('signed by a key that is not the trusted service key');
    if (r.prev_hash !== prev) return at(i === 0 ? 'does not start at genesis' : `does not link to receipt ${i - 1}`);
    const hash = receiptHash(r);
    if (hash !== r.hash) return at('contents changed after signing');
    let ok = false;
    try {
      ok = crypto.verify(null, Buffer.from(hash), publicFromRaw(r.service_key), Buffer.from(r.sig, 'base64'));
    } catch {}
    if (!ok) return at('signature does not verify');
    prev = r.hash;
  }
  return { ok: true, index: null, reason: null, length: chain.length };
}
