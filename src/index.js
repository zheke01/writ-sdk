// Writ — public API.
//
//   signMandate(mandate, userPrivateKey)      the user's sentence, signed
//   createVerifier({...}).check(request)      the service's local decision
//   signedFetch(...)                          the agent's signed HTTP call
//   verifyChain(receipts, servicePublicKey)   offline proof of what happened
//
// Everything below this line is a re-export of the real implementation; there is
// no mock path and no server in the decision.

import crypto from 'node:crypto';
import { signRequest, contentDigest } from './sig.js';
import { mandateDigest } from './mandate.js';

export { createVerifier, freshState, requestDigest } from './verifier.js';
export { signMandate, verifyMandate, mandateDigest, validateMandate } from './mandate.js';
export { verifyChain, appendReceipt, receiptHash, GENESIS } from './receipts.js';
export { signRequest, verifyRequest, contentDigest } from './sig.js';
export { generate, rawPublic, publicFromRaw } from './keys.js';
export { evaluate } from './policy.js';
export { canon } from './canon.js';

/**
 * Build, sign and send one HTTP request as the agent.
 * @param {string} url
 * @param {{method?:string, headers?:object, body?:string|Buffer, privateKey:KeyObject,
 *          keyid:string, mandate:{mandate:object,sig:string}, nonce?:string,
 *          created?:number, expires?:number}} opts
 * @returns {Promise<Response>} the response, with a `.writ` field ({keyid, nonce})
 */
export async function signedFetch(url, opts = {}) {
  const { method = 'POST', headers = {}, body = '', privateKey, keyid, mandate } = opts;
  const now = Math.floor(Date.now() / 1000);
  const nonce = opts.nonce ?? crypto.randomUUID();
  const created = opts.created ?? now;
  const expires = opts.expires ?? now + 120;

  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body ?? '');
  // Every covered header is signed, so it must be present before signing.
  const signed = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  signed['content-digest'] = contentDigest(buf);
  signed['writ-mandate-digest'] = mandateDigest(mandate);

  const sig = signRequest({ method, url, headers: signed, privateKey, keyid, nonce, created, expires });
  const res = await fetch(url, {
    method,
    headers: { ...signed, ...sig },
    body: buf.length ? buf : undefined,
  });
  res.writ = { keyid, nonce };
  return res;
}
