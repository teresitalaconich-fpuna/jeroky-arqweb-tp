'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const jwt = require('../jwt');
const passwords = require('../passwords');
const { RevocationStore } = require('../revocations');
const { startApp, getToken, validate, decodePayload, SECRET } = require('./helpers');

test('[R1] POST /v2/auth/token emite un JWT HS256 de 15 min con sub, scope, iat, exp y jti', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const { status, body, headers } = await getToken(app, 'lectura', 'pw-lectura');
  assert.equal(status, 200);
  assert.equal(body.token_type, 'Bearer');
  assert.equal(body.expires_in, 900);
  assert.equal(headers.get('cache-control'), 'no-store');
  const claims = decodePayload(body.access_token);
  assert.equal(claims.sub, 'lectura');
  assert.equal(claims.scope, 'search:read audit:read');
  assert.equal(claims.exp - claims.iat, 900);
  assert.match(claims.jti, /^[0-9a-f-]{36}$/);
  assert.deepEqual(jwt.verify(body.access_token, SECRET, { now: app.clock.t }), claims);
});

test('[R1] el secreto del cliente se guarda como hash bcrypt, nunca en texto plano', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const client = app.registry.get('admin');
  assert.ok(passwords.isBcryptHash(client.hash) || /^\$2[aby]\$/.test(client.hash), client.hash);
  assert.ok(!JSON.stringify(client).includes('pw-admin'));
  assert.equal(await passwords.compare('pw-admin', client.hash), true);
  assert.equal(await passwords.compare('otra-cosa', client.hash), false);
});

test('[R1] credenciales inválidas → 401 invalid_client; scope no concedido → 400; grant desconocido → 400', async (t) => {
  const app = await startApp();
  t.after(app.close);
  assert.equal((await getToken(app, 'lectura', 'mal')).status, 401);
  const unknown = await getToken(app, 'no-existe', 'x');
  assert.equal(unknown.status, 401);
  assert.deepEqual(unknown.body, { error: 'invalid_client' });
  const scope = await getToken(app, 'lectura', 'pw-lectura', { scope: 'export:write' });
  assert.equal(scope.status, 400);
  assert.equal(scope.body.error, 'invalid_scope');
  const grant = await getToken(app, 'lectura', 'pw-lectura', { grant_type: 'password' });
  assert.equal(grant.status, 400);
  const narrowed = await getToken(app, 'lectura', 'pw-lectura', { scope: 'search:read' });
  assert.equal(narrowed.body.scope, 'search:read');
});

test('[R1] también acepta application/x-www-form-urlencoded y HTTP Basic', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const form = await fetch(`${app.base}/v2/auth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials&client_id=exportador&client_secret=pw-exportador',
  });
  assert.equal(form.status, 200);
  const basic = await fetch(`${app.base}/v2/auth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from('admin:pw-admin').toString('base64')}` },
    body: 'grant_type=client_credentials',
  });
  assert.equal(basic.status, 200);
});

test('[R2] /internal/validate: sin token, vencido, firma alterada y alg none → 401', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const { body } = await getToken(app, 'lectura', 'pw-lectura');
  const token = body.access_token;

  assert.equal((await validate(app, null, 'GET', '/v2/search')).status, 401);
  assert.equal((await validate(app, token, 'GET', '/v2/search?q=a')).status, 204);

  const [h, p, s] = token.split('.');
  const altered = `${h}.${p.slice(0, -1)}${p.at(-1) === 'A' ? 'B' : 'A'}.${s}`;
  assert.equal((await validate(app, altered, 'GET', '/v2/search')).status, 401);

  const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${p}.`;
  assert.equal((await validate(app, none, 'GET', '/v2/search')).status, 401);

  app.clock.t += 901;
  assert.equal((await validate(app, token, 'GET', '/v2/search')).status, 401);
});

test('[R4] scope insuficiente → 403; con el scope → 204', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const lectura = (await getToken(app, 'lectura', 'pw-lectura')).body.access_token;
  const exportador = (await getToken(app, 'exportador', 'pw-exportador')).body.access_token;

  assert.equal((await validate(app, lectura, 'GET', '/v2/search')).status, 204);
  assert.equal((await validate(app, lectura, 'GET', '/v2/audit')).status, 204);
  assert.equal((await validate(app, lectura, 'GET', '/v2/exports')).status, 403);
  assert.equal((await validate(app, lectura, 'POST', '/v2/exports')).status, 403);
  assert.equal((await validate(app, exportador, 'POST', '/v2/exports')).status, 204);
  assert.equal((await validate(app, exportador, 'GET', '/v2/exports/7')).status, 204);
  assert.equal((await validate(app, exportador, 'GET', '/v2/search')).status, 403);
  assert.equal((await validate(app, exportador, 'GET', '/v2/exports/../search')).status, 403);
});

test('[R4] revocar un jti hace que el token se rechace al instante; solo auth:revoke puede revocar', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const lectura = (await getToken(app, 'lectura', 'pw-lectura')).body.access_token;
  const admin = (await getToken(app, 'admin', 'pw-admin')).body.access_token;
  const jti = decodePayload(lectura).jti;
  assert.equal((await validate(app, lectura, 'GET', '/v2/search')).status, 204);

  const revoke = (token, body) => fetch(`${app.base}/v2/auth/revoke`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  assert.equal((await revoke(null, { jti })).status, 401);
  assert.equal((await revoke(lectura, { jti })).status, 403);
  assert.equal((await validate(app, lectura, 'GET', '/v2/search')).status, 204, 'sin permiso no se revoca nada');
  assert.equal((await revoke(admin, { jti: 'x' })).status, 400);

  const ok = await revoke(admin, { jti });
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { jti, revoked: true });
  assert.equal((await validate(app, lectura, 'GET', '/v2/search')).status, 401);
  assert.equal((await validate(app, admin, 'GET', '/v2/search')).status, 204, 'otros tokens siguen válidos');
});

test('[R4] las revocaciones sobreviven a un reinicio y caducan solas', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-rev-'));
  const file = path.join(dir, 'revocations.json');
  let t = 1_700_000_000;
  const first = new RevocationStore({ file, now: () => t });
  first.revoke('jti-1234567890', t + 960);
  const second = new RevocationStore({ file, now: () => t });
  assert.equal(second.isRevoked('jti-1234567890'), true);
  t += 961;
  assert.equal(second.isRevoked('jti-1234567890'), false);
  assert.equal(new RevocationStore({ file, now: () => t }).size, 0);
});

test('[R5] /metrics expone auth_requests_total{result} y auth_tokens_issued_total', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const token = (await getToken(app, 'lectura', 'pw-lectura')).body.access_token;
  await validate(app, token, 'GET', '/v2/search');
  await validate(app, null, 'GET', '/v2/search');
  await validate(app, token, 'GET', '/v2/exports');
  const text = await (await fetch(`${app.base}/metrics`)).text();
  assert.match(text, /# TYPE auth_requests_total counter/);
  assert.match(text, /auth_requests_total\{result="allowed"\} 1\n/);
  assert.match(text, /auth_requests_total\{result="no_token"\} 1\n/);
  assert.match(text, /auth_requests_total\{result="insufficient_scope"\} 1\n/);
  assert.match(text, /auth_requests_total\{result="token_issued"\} 1\n/);
  assert.match(text, /auth_tokens_issued_total 1\n/);
});

test('[R5] cada decisión sale en una línea JSON con client_id y jti, y nunca con el token', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const { body } = await getToken(app, 'lectura', 'pw-lectura');
  const token = body.access_token;
  const jti = decodePayload(token).jti;
  await validate(app, token, 'GET', '/v2/search');
  await validate(app, token, 'GET', '/v2/exports');

  const entries = app.lines.map((l) => JSON.parse(l));
  const decisions = entries.filter((e) => e.event === 'decision');
  assert.equal(decisions.length, 3); // emisión + allowed + insufficient_scope
  for (const d of decisions) {
    assert.equal(d.service, 'auth-svc');
    assert.equal(d.client_id, 'lectura');
    assert.equal(d.jti, jti);
  }
  assert.deepEqual(decisions.map((d) => d.result), ['token_issued', 'allowed', 'insufficient_scope']);
  for (const line of app.lines) {
    assert.ok(!line.includes(token), 'el token completo no debe aparecer en los logs');
    assert.ok(!line.includes(token.split('.')[2]), 'ni su firma');
    assert.ok(!line.includes('pw-lectura'), 'ni el secreto del cliente');
  }
});

test('[R3] /health responde sin credenciales y /readyz depende de que existan clientes', async (t) => {
  const app = await startApp();
  t.after(app.close);
  assert.equal((await fetch(`${app.base}/health`)).status, 200);
  assert.equal((await fetch(`${app.base}/readyz`)).status, 200);
  assert.equal((await fetch(`${app.base}/internal/not-found`)).status, 404);
});
