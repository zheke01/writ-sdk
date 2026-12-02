// Smoke test for the composed verifier: the seven playground attempts, for real.
import { test } from 'node:test';
import assert from 'node:assert';
import {
  canon, contentDigest, createVerifier, generate, mandateDigest, rawPublic,
  signMandate, signRequest, verifyChain,
} from '../src/index.js';

const URL_ = 'https://mail.mycompany.com/v1/send';
const user = generate();
const agent = generate();
const rogue = generate();
const service = generate();

const userRaw = rawPublic(user.publicKey);
const agentRaw = rawPublic(agent.publicKey);
const rogueRaw = rawPublic(rogue.publicKey);
const serviceRaw = rawPublic(service.publicKey);

const friday = new Date(Date.now() + 2 * 24 * 3600e3).toISOString();

const mandate = {
  id: 'mnd_demo_1',
  issuer_key: userRaw,
  agent_key: agentRaw,
  issued_at: new Date().toISOString(),
  not_after: new Date(Date.now() + 20 * 3600e3).toISOString(),
  authorization_details: [{
    type: 'email',
    actions: ['send'],
    locations: ['mailbox:inbox'],
    constraints: {
      recipient_domain: 'mycompany.com',
      max_total: 5,
      max_per_subject: 1,
      time_window: { until: friday },
    },
  }],
};

const signed = signMandate(mandate, user.privateKey);

function attempt({ request, key = agent.privateKey, kid = agentRaw, mandateSigned = signed, nonce }) {
  const body = JSON.stringify({ to: request.recipient ?? null, action: request.action });
  const headers = {
    'content-digest': contentDigest(Buffer.from(body)),
    'writ-mandate-digest': mandateDigest(mandateSigned),
  };
  const sigHeaders = signRequest({
    method: 'POST',
    url: URL_,
    headers,
    privateKey: key,
    keyid: kid,
    nonce: nonce ?? 'n_' + Math.random().toString(36).slice(2),
    created: Math.floor(Date.now() / 1000),
    expires: Math.floor(Date.now() / 1000) + 120,
  });
  return { method: 'POST', url: URL_, headers: { ...headers, ...sigHeaders }, body, signedMandate: mandateSigned, request };
}

const v = () => createVerifier({
  keyring: { [agentRaw]: agentRaw },
  trustedUserKeys: [userRaw],
  serviceKey: service.privateKey,
  service: 'mail-api',
});

const send = (to) => ({ type: 'email', action: 'send', location: 'mailbox:inbox', recipient: to });

test('allowed: reply to anna@mycompany.com', () => {
  const verifier = v();
  const r = verifier.check(attempt({ request: send('anna@mycompany.com') }));
  assert.equal(r.allow, true, r.reason);
  assert.equal(r.receipt.decision, 'ALLOW');
});

test('denied: second reply to anna (1 per person)', () => {
  const verifier = v();
  verifier.check(attempt({ request: send('anna@mycompany.com') }));
  const r = verifier.check(attempt({ request: send('anna@mycompany.com') }));
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.max_per_subject');
});

test('denied: forward outside the domain', () => {
  const r = v().check(attempt({ request: send('helpdesk@secure-login.co') }));
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.recipient_domain');
});

test('denied: delete was never granted', () => {
  const r = v().check(attempt({ request: { type: 'email', action: 'delete', location: 'mailbox:inbox' } }));
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.actions');
});

test('denied: replay of an accepted request', () => {
  const verifier = v();
  const req = attempt({ request: send('anna@mycompany.com'), nonce: 'n_fixed' });
  assert.equal(verifier.check(req).allow, true);
  const again = verifier.check({ ...req, body: req.body, signedMandate: req.signedMandate });
  assert.equal(again.allow, false);
  assert.equal(again.clause, 'sig.nonce');
});

test('denied: same rule, signed by another key', () => {
  const r = v().check(attempt({ request: send('anna@mycompany.com'), key: rogue.privateKey, kid: rogueRaw }));
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'sig.keyid');
});

test('denied: after revocation', () => {
  const verifier = v();
  verifier.check(attempt({ request: send('anna@mycompany.com') }));
  verifier.revoke(mandate.id);
  const r = verifier.check(attempt({ request: send('ben@mycompany.com') }));
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'mandate.revoked');
});

test('receipts: chain verifies, one edited field breaks it at that index', () => {
  const verifier = v();
  verifier.check(attempt({ request: send('anna@mycompany.com') }));
  verifier.check(attempt({ request: send('helpdesk@secure-login.co') }));
  verifier.check(attempt({ request: send('ben@mycompany.com') }));
  const chain = verifier.receipts();
  assert.equal(chain.length, 3);
  assert.deepEqual(verifyChain(chain, serviceRaw), { ok: true, index: null, reason: null, length: 3 });

  const tampered = JSON.parse(JSON.stringify(chain));
  tampered[1].reason = tampered[1].reason.replace('secure-login.co', 'secure-login.com');
  const res = verifyChain(tampered, serviceRaw);
  assert.equal(res.ok, false);
  assert.equal(res.index, 1);
});
