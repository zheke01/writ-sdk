import crypto from 'node:crypto';

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex'); // Ed25519 SPKI header

export const generate = () => crypto.generateKeyPairSync('ed25519');

// Accepts a public key object, or a private key object (whose public half is
// what actually gets published).
export const rawPublic = (key) =>
  (key.type === 'private' ? crypto.createPublicKey(key) : key)
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('base64url');

export function publicFromRaw(b64url) {
  const raw = Buffer.from(b64url, 'base64url');
  if (raw.length !== 32) throw new Error('bad public key length');
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}
