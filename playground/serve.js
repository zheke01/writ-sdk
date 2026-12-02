// playground/serve.js
//
// The smallest possible HTTP shell around the real Writ verifier.
//   GET  /              -> 302 /playground
//   GET  /playground    -> the page
//   POST /api/state     -> { id } runs one attempt, returns the new state
//   POST /api/revoke    -> revokes the live mandate
//   POST /api/reset     -> new keys, new mandate, empty chain
//   POST /api/verify    -> real verifyChain over the real chain
//   POST /api/tamper    -> real verifyChain over a one-byte-edited copy
//   GET  /api/receipts  -> current state (same shape as the POSTs)
//
// No dependencies beyond node:http. No outbound requests. The page needs no
// network of its own either, so it works offline.
//
// Mounting the same handler in an existing app (their real app is on :4000).
// The page calls the absolute paths /api/*, so whatever serves it must own these
// six: /api/state /api/revoke /api/reset /api/verify /api/tamper /api/receipts.
// If the real app already serves /api/*, run this on its own port instead
// (the default below) and link to it.
//
//   import http from 'node:http';
//   import { createHandler } from './playground/serve.js';
//   const playground = createHandler();          // one live session, in memory
//   http.createServer((req, res) => {
//     const p = (req.url || '').split('?')[0];
//     if (p === '/' || p.startsWith('/playground') || p.startsWith('/api/')) {
//       return playground(req, res);             // it answers its own 404/405
//     }
//     // ...the real app's routes on :4000...
//   }).listen(4000);
//
// Run this file directly instead to get it on its own port:
//   node playground/serve.js          (PORT defaults to 4010)

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createSession,
  revokeNow,
  runAttempt,
  snapshot,
  tamperNow,
  verifyNow,
} from './state.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PAGE = path.join(HERE, 'index.html');
const DEFAULT_PORT = 4010;
const MAX_BODY = 64 * 1024;

function send(res, code, body, type = 'application/json; charset=utf-8') {
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(code, {
    'content-type': type,
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

function methodNotAllowed(res, allow) {
  res.setHeader('allow', allow);
  send(res, 405, { error: `method not allowed, use ${allow}` });
  return true;
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error('body too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('invalid JSON body');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('body must be a JSON object');
  }
  return parsed;
}

/**
 * Build the handler. Each call gets its own session (its own keys, mandate and
 * chain), so two mounts never share state.
 * @returns {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => Promise<boolean>}
 */
export function createHandler() {
  let session = createSession();
  let lastActivity = Date.now();
  // A fresh page load means a fresh demo. Without this, one visitor's revoke (or
  // a judge who left the tab open) hands the next visitor a dead rule, and every
  // attempt on a first click reads "you took this back" — true, but confusing.
  // An active session is left alone: lastActivity moves on every attempt.
  const TTL_MS = 3 * 60 * 1000;
  const freshIfStale = () => {
    if (session.revoked || Date.now() - lastActivity > TTL_MS) {
      session = createSession();
      lastActivity = Date.now();
    }
  };

  /**
   * POST-only wrapper: parse JSON, hand it to fn, and turn any throw into a
   * readable 400/500 instead of a dead socket.
   */
  const post = (fn) => async (req, res) => {
    let body;
    try {
      body = await readJson(req);
    } catch (err) {
      send(res, 400, { error: err.message });
      return true;
    }
    try {
      await fn(body);
    } catch (err) {
      if (!res.headersSent) send(res, 500, { error: err?.message ?? 'internal error' });
      else res.end();
    }
    return true;
  };

  return async function handler(req, res) {
    let route;
    try {
      route = new URL(req.url ?? '/', 'http://localhost').pathname.replace(/\/+$/, '') || '/';
    } catch {
      send(res, 400, { error: 'bad url' });
      return true;
    }

    const isGet = req.method === 'GET' || req.method === 'HEAD';

    try {
      // ---- pages ---------------------------------------------------------
      if (route === '/') {
        if (!isGet) return methodNotAllowed(res, 'GET');
        res.writeHead(302, { location: '/playground', 'cache-control': 'no-store' });
        res.end();
        return true;
      }

      if (route === '/playground' || route === '/playground/index.html') {
        if (!isGet) return methodNotAllowed(res, 'GET');
        freshIfStale();
        let html;
        try {
          html = await fs.readFile(PAGE, 'utf8');
        } catch {
          send(res, 500, { error: 'index.html is missing next to serve.js' });
          return true;
        }
        send(res, 200, html, 'text/html; charset=utf-8');
        return true;
      }

      // ---- api -----------------------------------------------------------
      if (!isGet && route !== '/api/receipts') lastActivity = Date.now();
      if (route === '/api/receipts') {
        if (!isGet) return methodNotAllowed(res, 'GET');
        send(res, 200, snapshot(session));
        return true;
      }

      if (route === '/api/state') {
        if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
        return post((body) => {
          if (typeof body.noRules === 'boolean') session.noRules = body.noRules;
          const id = typeof body.id === 'string' ? body.id : '';
          if (!id) {
            // A mode change with no attempt: no verdict, just the new state.
            send(res, 200, { ...snapshot(session), verdict: null });
            return;
          }
          const out = runAttempt(session, id, {
            recipient: typeof body.recipient === 'string' ? body.recipient : undefined,
          });
          if (out.error) send(res, 400, { error: out.error, ...snapshot(session) });
          else send(res, 200, { ...snapshot(session), verdict: out.verdict });
        })(req, res);
      }

      if (route === '/api/revoke') {
        if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
        return post(() => {
          const out = revokeNow(session);
          send(res, 200, { ...snapshot(session), revoke: out });
        })(req, res);
      }

      if (route === '/api/reset') {
        if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
        return post(() => {
          session = createSession(); // new keys, new mandate, empty chain
          send(res, 200, { ...snapshot(session), reset: true });
        })(req, res);
      }

      if (route === '/api/verify') {
        if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
        return post(() => {
          send(res, 200, { ...verifyNow(session), counts: snapshot(session).counts });
        })(req, res);
      }

      if (route === '/api/tamper') {
        if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
        return post(() => {
          send(res, 200, tamperNow(session));
        })(req, res);
      }

      send(res, 404, { error: `no route ${route}` });
      return true;
    } catch (err) {
      // Never leave the page without an answer it can show.
      try {
        if (!res.headersSent) send(res, 500, { error: err?.message ?? 'internal error' });
        else res.end();
      } catch {}
      return true;
    }
  };
}

// Direct run: node playground/serve.js
const invokedDirectly =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  const port = Number(process.env.PORT ?? DEFAULT_PORT);
  const handler = createHandler();
  const server = http.createServer((req, res) => {
    handler(req, res);
  });
  server.listen(port, () => {
    console.log(`Writ playground: http://localhost:${port}/playground`);
  });
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

export default createHandler;
