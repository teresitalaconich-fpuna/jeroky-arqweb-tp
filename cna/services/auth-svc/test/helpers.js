'use strict';

const { createApp } = require('../app');
const { buildRegistry } = require('../clients');
const { RevocationStore } = require('../revocations');
const { createMetrics } = require('../metrics');
const { createLogger } = require('../logger');

const SECRET = 'secreto-de-prueba-con-mas-de-32-caracteres-xyz';
const CLIENTS = [
  { client_id: 'lectura', secret: 'pw-lectura', scopes: ['search:read', 'audit:read'] },
  { client_id: 'exportador', secret: 'pw-exportador', scopes: ['export:write', 'export:read'] },
  { client_id: 'admin', secret: 'pw-admin', scopes: ['search:read', 'audit:read', 'export:write', 'export:read', 'auth:revoke'] },
];

// Levanta auth-svc en un puerto libre con reloj controlable y logs capturados.
async function startApp({ file = null, clock = { t: 1_700_000_000 } } = {}) {
  const lines = [];
  const config = { jwtSecret: SECRET, tokenTtl: 900, bcryptRounds: 4 };
  const registry = await buildRegistry(CLIENTS, 4);
  const now = () => clock.t;
  const revocations = new RevocationStore({ file, now });
  const metrics = createMetrics({ revokedSize: () => revocations.size });
  const server = createApp({ config, registry, revocations, metrics, log: createLogger((l) => lines.push(l)), now });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    base: `http://127.0.0.1:${server.address().port}`,
    lines, clock, config, registry, revocations, metrics,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function getToken(app, clientId, secret, extra = {}) {
  const res = await fetch(`${app.base}/v2/auth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials', client_id: clientId, client_secret: secret, ...extra }),
  });
  return { status: res.status, body: await res.json(), headers: res.headers };
}

// Lo mismo que hace nginx con auth_request.
function validate(app, token, method, uri) {
  const headers = { 'x-original-method': method, 'x-original-uri': uri };
  if (token) headers.authorization = `Bearer ${token}`;
  return fetch(`${app.base}/internal/validate`, { headers });
}

const decodePayload = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));

module.exports = { startApp, getToken, validate, decodePayload, SECRET, CLIENTS };
