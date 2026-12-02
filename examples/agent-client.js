// The agent side: sign one request with the agent's own key; the service decides.
//   node examples/agent-client.js                        # to@mycompany.com -> allow
//   node examples/agent-client.js --outside              # to@secure-login.co -> deny
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { signedFetch } from '../src/index.js';

const FILE = new URL('./.keys.json', import.meta.url);
const keys = JSON.parse(readFileSync(FILE, 'utf8')); // start the server once to create it
const [url = 'http://localhost:4001/send'] = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const to = process.argv.includes('--outside') ? 'helpdesk@secure-login.co' : 'anna@mycompany.com';

const res = await signedFetch(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ to, text: 'hi' }),
  privateKey: crypto.createPrivateKey(keys.agent.private),
  keyid: keys.agent.public,
  mandate: keys.mandate,
});
console.log(`POST ${url} to=${to}`);
console.log(res.status, await res.text());
