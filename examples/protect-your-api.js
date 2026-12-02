// The service side: verify a signed request locally. No LLM, no Writ server.
//   node examples/protect-your-api.js
import crypto from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { createVerifier, generate, rawPublic, signMandate } from '../src/index.js';

const FILE = new URL('./.keys.json', import.meta.url);
const pair = () => {
  const { privateKey } = generate();
  return { public: rawPublic(privateKey), private: privateKey.export({ format: 'pem', type: 'pkcs8' }) };
};
if (!existsSync(FILE)) {
  writeFileSync(FILE, JSON.stringify({ user: pair(), agent: pair(), service: pair() }, null, 2));
  console.log('wrote examples/.keys.json — keep it, it is your demo identity');
}
const keys = JSON.parse(readFileSync(FILE, 'utf8'));
const at = (s) => new Date(Date.now() + s * 1000).toISOString();

// The grant this service honours: one action, one host, one recipient domain, 20 sends, 1 hour.
const mandate = {
  id: 'demo-1', issuer_key: keys.user.public, agent_key: keys.agent.public,
  issued_at: at(0), not_after: at(3600),
  authorization_details: [{
    type: 'email.send', actions: ['send'], locations: ['localhost:4001'],
    constraints: { recipient_domain: 'mycompany.com', max_total: 20, max_per_subject: 5, time_window: { until: at(3600) } },
  }],
};
const signedMandate = signMandate(mandate, crypto.createPrivateKey(keys.user.private));
writeFileSync(FILE, JSON.stringify({ ...keys, mandate: signedMandate }, null, 2));

const verifier = createVerifier({
  keyring: { [keys.agent.public]: keys.agent.public },
  trustedUserKeys: [keys.user.public],
  serviceKey: crypto.createPrivateKey(keys.service.private),
  service: 'inbox.example',
});
console.log('mandate this service accepts:\n' + JSON.stringify(mandate, null, 2));

createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const to = (() => { try { return JSON.parse(body.toString()).to; } catch { return undefined; } })();
  const d = verifier.check({
    method: req.method, url: `http://${req.headers.host}${req.url}`, headers: req.headers,
    body, signedMandate,
    request: { type: 'email.send', action: 'send', location: req.headers.host, recipient: to },
  });
  console.log(`${d.allow ? 'ALLOW' : 'DENY '} ${to} ${d.clause ?? ''} seq=${d.seq}`);
  res.writeHead(d.allow ? 200 : 403, { 'content-type': 'application/json' });
  res.end(JSON.stringify(d.allow ? { receipt: d.receipt } : { clause: d.clause, reason: d.reason }));
}).listen(4001, () => console.log('service on http://localhost:4001/send'));
