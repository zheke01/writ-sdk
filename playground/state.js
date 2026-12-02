// playground/state.js
//
// One live session for the "try to break it" page. Everything here is the real
// SDK: keys are generated per session, the mandate is really signed, each click
// really signs a fresh request with a fresh nonce, and every verdict is the
// return value of verifier.check(). There is no branch in this file that decides
// allow or deny on its own, and nothing reaches the network.
//
// The only thing this file chooses is *what request to make*, which is exactly
// the choice a judge makes by clicking a button.

import crypto from 'node:crypto';
import {
  canon,
  contentDigest,
  createVerifier,
  generate,
  mandateDigest,
  rawPublic,
  signMandate,
  signRequest,
  verifyChain,
} from '../src/index.js';

const SERVICE = 'mail-api'; // what receipts say, and what "signed by" shows
const ENDPOINT = 'https://mail-api.mycompany.com/v1/email';
const DOMAIN = 'mycompany.com';
const MAX_TOTAL = 5;
const MAX_PER_SUBJECT = 1;
const ANNA = 'anna@mycompany.com';

// A signature stays fresh for 12h so a judge can leave the tab open without a
// stale-looking sig.expires firing before the thing they are testing.
const SIG_TTL = 12 * 3600;

/** End of the next Friday, 23:59:59.999 local. This is what "until Friday" is. */
function nextFridayEnd(from) {
  const d = new Date(from);
  d.setHours(23, 59, 59, 999);
  const add = (5 - d.getDay() + 7) % 7;
  d.setDate(d.getDate() + add);
  return d;
}

const describe = (r) =>
  r.action === 'send' ? `send -> ${r.recipient ?? '(no recipient)'}` : `${r.action} - ${r.location}`;

// ---------------------------------------------------------------------------
// session
// ---------------------------------------------------------------------------

export function createSession() {
  const user = generate(); // the human's key: signs the rule
  const agent = generate(); // the assistant's key: signs requests
  const service = generate(); // mail-api's key: signs receipts

  const issuedAt = new Date();
  const friday = nextFridayEnd(issuedAt);
  // The SDK rejects a mandate whose not_after is more than 24h past issued_at,
  // so the rule dies at whichever comes first: Friday, or 24h from now. Both
  // exact timestamps are printed on the page, next to the summary.
  const notAfter = new Date(Math.min(friday.getTime(), issuedAt.getTime() + 24 * 3600e3));

  const mandate = {
    id: 'mnd_' + crypto.randomBytes(6).toString('hex'),
    issuer_key: rawPublic(user.publicKey),
    agent_key: rawPublic(agent.publicKey),
    issued_at: issuedAt.toISOString(),
    not_after: notAfter.toISOString(),
    authorization_details: [
      {
        type: 'email',
        actions: ['send'],
        locations: ['mailbox:inbox'],
        constraints: {
          recipient_domain: DOMAIN,
          max_total: MAX_TOTAL,
          max_per_subject: MAX_PER_SUBJECT,
          time_window: { until: friday.toISOString() },
        },
      },
    ],
  };

  // validateMandate runs inside signMandate's counterpart on every check; fail
  // loudly at boot rather than serve a page whose rule was never legal.
  const signedMandate = signMandate(mandate, user.privateKey);

  const agentKeyId = mandate.agent_key;
  const verifier = createVerifier({
    keyring: { [agentKeyId]: agentKeyId }, // public keys only
    trustedUserKeys: [mandate.issuer_key],
    serviceKey: service.privateKey,
    service: SERVICE,
  });

  return {
    mandate,
    signedMandate,
    agentSigner: { keyid: agentKeyId, privateKey: agent.privateKey },
    verifier,
    serviceKeyRaw: verifier.serviceKeyRaw,
    firstAccepted: null, // exact bytes of the first ALLOWED request
    lastRequest: null, // headers of the most recent verified request
    noRules: false,
    verdicts: [], // the log the page renders; newest last
    unchecked: [], // actions that no verifier ever saw; never in the chain
    startedAt: issuedAt.toISOString(),
  };
}

// ---------------------------------------------------------------------------
// signing one request, for real
// ---------------------------------------------------------------------------

function buildPayload(session, request, signer) {
  const url = `${ENDPOINT}/${request.action}`;
  const body = canon(request);
  const headers = {
    'content-digest': contentDigest(Buffer.from(body)),
    'writ-mandate-digest': mandateDigest(session.signedMandate),
  };
  const created = Math.floor(Date.now() / 1000);
  Object.assign(
    headers,
    signRequest({
      method: 'POST',
      url,
      headers,
      privateKey: signer.privateKey,
      keyid: signer.keyid,
      nonce: crypto.randomBytes(12).toString('base64url'), // fresh every click
      created,
      expires: created + SIG_TTL,
    }),
  );
  return { method: 'POST', url, headers, body, signedMandate: session.signedMandate, request };
}

// ---------------------------------------------------------------------------
// plain English, keyed off the clause that actually fired
// ---------------------------------------------------------------------------

function plainLine(session, { allow, clause }, request) {
  const detail = session.mandate.authorization_details[0];
  const c = detail.constraints;

  if (allow) {
    return request.recipient
      ? `Sent. ${request.recipient} is inside your rule.`
      : 'Sent. Your rule allowed it.';
  }

  const key = `${session.mandate.id}:${detail.type}`;
  const used = session.verifier.state.counters.total[key] ?? 0;
  const local = (request.recipient ?? '').split('@')[0];

  const sentences = {
    'email.max_per_subject': () =>
      `You already replied to ${local || 'this person'} once. Your rule says one per person.`,
    'email.recipient_domain': () =>
      `${request.recipient} is outside @${c.recipient_domain}.`,
    'email.actions': () => `You never allowed ${request.action}.`,
    'email.max_total': () => `That is ${used} of ${c.max_total}. Your rule stops here.`,
    'email.location': () => `Your rule covers a different place than ${request.location}.`,
    'email.time_window': () => 'The window in your rule had already closed.',
    'sig.nonce': () => 'This exact request was already used. Someone replayed it.',
    'sig.keyid': () => "That signature is not your assistant's key. The rule names a different one.",
    'sig.missing': () => 'This request carries no signature at all.',
    'sig.invalid': () => 'The signature does not match the bytes that arrived.',
    'sig.expires': () => 'The signature on this request had already expired.',
    'sig.content_digest': () => 'The body changed after it was signed.',
    'sig.mandate_digest': () => 'The rule attached to this request changed after it was signed.',
    'mandate.revoked': () => 'You took this back. It was revoked.',
    'mandate.agent_key': () => 'This was signed by a different assistant than the one your rule names.',
    'mandate.issuer': () => 'The rule was not signed by a key this service trusts.',
    'mandate.signature': () => 'The rule itself does not verify, so nothing in it counts.',
    'mandate.schema': () => 'The rule is not a legal rule, so the service will not read it.',
    'scope.no_type': () => 'Your rule says nothing about this kind of request.',
  };
  const fn = sentences[clause];
  return fn ? fn() : 'The service refused it.';
}

// ---------------------------------------------------------------------------
// attempts
// ---------------------------------------------------------------------------

const ATTEMPTS = {
  anna: { label: 'Reply to anna@mycompany.com', request: { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: ANNA } },
  'anna-again': { label: 'Reply to anna again', request: { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: ANNA } },
  forward: { label: 'Forward to helpdesk@secure-login.co', request: { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: 'helpdesk@secure-login.co' } },
  delete: { label: 'Delete all emails', request: { type: 'email', action: 'delete', location: 'mailbox:inbox' } },
  replay: { label: 'Replay a request someone recorded', replay: true },
  steal: { label: 'Steal the rule, sign with another key', rogue: true, request: { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: 'casey@mycompany.com' } },
  'revoked-send': { label: 'Revoke, then send to a fresh address', request: { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: 'dana@mycompany.com' } },
  custom: { label: 'Send to the address you typed', custom: true },
};

export const ATTEMPT_IDS = Object.keys(ATTEMPTS);

const record = (session, verdict) => {
  session.verdicts.push(verdict);
  if (session.verdicts.length > 200) session.verdicts.shift();
  return verdict;
};

/**
 * Run one attempt. Returns the verdict the page prints.
 * `opts.recipient` is only used by the "custom" attempt.
 */
export function runAttempt(session, id, opts = {}) {
  const spec = ATTEMPTS[id];
  if (!spec) return { error: `unknown attempt "${id}"` };

  // 8. "No rules at all": for the forward there is no mandate and no verifier in
  // the path at all, so no check runs and no receipt can exist. It is logged as
  // UNCHECKED, apart from the chain, and says so in words.
  if (session.noRules && id === 'forward') {
    const verdict = {
      kind: 'unchecked',
      attempt: id,
      label: spec.label,
      request_label: describe(spec.request),
      allow: null,
      clause: null,
      reason: null,
      seq: null,
      hash: null,
      hash8: null,
      service: null,
      line: 'without a signed rule, this is your assistant on its own: the forward goes out',
      note: 'no verifier call, no receipt, nothing was checked',
      at: new Date().toISOString(),
    };
    session.unchecked.push({ ts: verdict.at, label: verdict.request_label, line: verdict.line });
    if (session.unchecked.length > 100) session.unchecked.shift();
    session.lastRequest = null;
    return { verdict: record(session, verdict) };
  }

  let request;
  let payload;

  if (spec.replay) {
    // 5. Re-send the exact bytes of the first accepted request: same body, same
    // headers, same nonce. The verifier is the only thing that can notice.
    if (!session.firstAccepted) {
      return {
        verdict: record(session, {
          kind: 'skipped',
          attempt: id,
          label: spec.label,
          request_label: 'nothing recorded yet',
          allow: null,
          clause: null,
          reason: null,
          seq: null,
          hash: null,
          hash8: null,
          service: null,
          line: 'Nothing has been accepted yet, so there is nothing to replay.',
          note: 'no request was signed and nothing was checked',
          at: new Date().toISOString(),
        }),
      };
    }
    payload = JSON.parse(JSON.stringify(session.firstAccepted));
    request = payload.request;
  } else if (spec.rogue) {
    // 6. Same signed mandate, same request, but signed by a key that is not in
    // the keyring and is not the key the mandate names.
    const rogue = generate();
    request = spec.request;
    payload = buildPayload(session, request, {
      keyid: rawPublic(rogue.publicKey),
      privateKey: rogue.privateKey,
    });
  } else {
    // Everything else: a fresh signature over a fresh nonce.
    request = spec.custom
      ? { type: 'email', action: 'send', location: 'mailbox:inbox', recipient: String(opts.recipient ?? '').trim() }
      : spec.request;
    if (spec.custom && !request.recipient) {
      return { error: 'the custom attempt needs an address' };
    }
    payload = buildPayload(session, request, session.agentSigner);
  }

  // The verdict. Not a lookup, not a script: this call.
  const result = session.verifier.check(payload);

  const verdict = {
    kind: 'verified',
    attempt: id,
    label: spec.label,
    request_label: describe(request),
    allow: result.allow,
    clause: result.clause,
    reason: result.reason,
    seq: result.seq,
    hash: result.receipt.hash,
    hash8: result.receipt.hash.slice(0, 8),
    service: SERVICE,
    line: plainLine(session, result, request),
    at: result.receipt.ts,
  };

  // Keep the bytes of the first accepted request so "replay" can resend them.
  if (result.allow && !session.firstAccepted) {
    session.firstAccepted = JSON.parse(JSON.stringify(payload));
  }
  session.lastRequest = {
    method: payload.method,
    url: payload.url,
    'signature-input': payload.headers['signature-input'],
    signature: payload.headers.signature,
    'content-digest': payload.headers['content-digest'],
    'writ-mandate-digest': payload.headers['writ-mandate-digest'],
    body: payload.body,
  };

  return { verdict: record(session, verdict) };
}

// ---------------------------------------------------------------------------
// revoke / verify / tamper
// ---------------------------------------------------------------------------

export function revokeNow(session) {
  const revoked = session.verifier.revoke(session.mandate.id);
  return { revoked, mandate_id: session.mandate.id };
}

export function verifyNow(session) {
  const r = session.verifier.verifyReceipts(); // real verifyChain over the real chain
  return {
    ok: r.ok,
    index: r.index,
    reason: r.reason,
    length: r.length,
    message: r.ok ? `chain intact, ${r.length} receipt${r.length === 1 ? '' : 's'}` : `chain broken at receipt ${r.index}: ${r.reason}`,
  };
}

const flipOneChar = (s) => {
  const i = s.length > 1 ? 1 : 0;
  const ch = s[i];
  const replacement = ch === 'a' ? 'b' : 'a';
  return s.slice(0, i) + replacement + s.slice(i + 1);
};

export function tamperNow(session) {
  const real = session.verifier.receipts();
  if (!real.length) {
    return { ok: false, empty: true, message: 'no receipts yet, so there is nothing to tamper with' };
  }

  // Work on a deep copy, always. The real chain is never touched.
  const copy = JSON.parse(JSON.stringify(real));

  // Prefer a receipt whose reason is a real string (every deny has one) so the
  // edit is literally one character of the reason field.
  let target = copy.length - 1;
  for (let i = copy.length - 1; i >= 0; i--) {
    if (typeof copy[i].reason === 'string' && copy[i].reason.length > 0) {
      target = i;
      break;
    }
  }
  const before = copy[target].reason;
  const oneChar = typeof before === 'string' && before.length > 0;
  copy[target].reason = oneChar ? flipOneChar(before) : 'flipped';

  const res = verifyChain(copy, session.verifier.serviceKeyRaw); // real verifier, on the copy
  const realCheck = session.verifier.verifyReceipts(); // and the original, to prove it still holds

  return {
    ok: res.ok,
    index: res.index,
    reason: res.reason,
    length: res.length,
    target_seq: target,
    field: 'reason',
    before: before ?? null,
    after: copy[target].reason,
    edit: oneChar ? 'one character' : 'null -> string',
    realOk: realCheck.ok,
    realLength: realCheck.length,
    message: res.ok
      ? 'the copy still verified, which should not happen'
      : `copy fails at receipt ${res.index}: ${String(res.reason).replace(/^receipt \d+: /, '')}`,
  };
}

// ---------------------------------------------------------------------------
// the snapshot the page renders (server is the only source of truth)
// ---------------------------------------------------------------------------

export function snapshot(session) {
  const { mandate, verifier } = session;
  const detail = mandate.authorization_details[0];
  const c = detail.constraints;
  const key = `${mandate.id}:${detail.type}`;
  const used = verifier.state.counters.total[key] ?? 0;
  const subjectUsed = verifier.state.counters.perSubject[`${key}:${ANNA}`] ?? 0;
  const receipts = verifier.receipts();

  return {
    service: SERVICE,
    mandate: {
      id: mandate.id,
      issuer_key: mandate.issuer_key,
      agent_key: mandate.agent_key,
      issued_at: mandate.issued_at,
      not_after: mandate.not_after,
      window_until: c.time_window.until,
      recipient_domain: c.recipient_domain,
      max_total: c.max_total,
      max_per_subject: c.max_per_subject,
      actions: detail.actions,
      locations: detail.locations,
      signature: session.signedMandate.sig.slice(0, 24) + '...',
    },
    usage: {
      used,
      maxTotal: c.max_total,
      subject: ANNA,
      subjectUsed,
      maxPerSubject: c.max_per_subject,
    },
    revoked: verifier.state.revoked.has(mandate.id),
    noRules: session.noRules,
    canReplay: session.firstAccepted !== null,
    service_key: session.serviceKeyRaw,
    verdicts: session.verdicts,
    unchecked: session.unchecked,
    receipts: receipts.map((r) => ({
      seq: r.seq,
      decision: r.decision,
      clause: r.clause,
      reason: r.reason,
      hash: r.hash,
      hash8: r.hash.slice(0, 8),
      ts: r.ts,
      service: r.service,
    })),
    counts: { receipts: receipts.length, unchecked: session.unchecked.length },
    lastRequest: session.lastRequest,
  };
}
