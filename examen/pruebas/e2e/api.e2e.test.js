'use strict';

// Pruebas e2e de la variante C contra el gateway REAL (el nginx.conf del TP) y auth-svc REAL.
// Los servicios de negocio y el monolito son un stub (examen/stubs/upstream-stub.js).
// Se ejecutan con `make examen-e2e`, que levanta examen/compose.e2e.yml.
//
// Los nombres llevan [R#] para que verificar.js los asigne a cada requisito.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

if (process.env.E2E_INSECURE === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const BASE = process.env.E2E_BASE_URL || 'https://127.0.0.1:4443';
const AUTH_DIRECT = process.env.E2E_AUTH_URL || 'http://127.0.0.1:4105';
const COMPOSE = ['compose', '-p', 'examen-e2e', '-f', 'examen/compose.e2e.yml'];
const JWT_SECRET = 'e2e-clave-solo-para-pruebas-0123456789abcdef'; // el mismo de compose.e2e.yml
const SECRETS = { 'cliente-lectura': 'e2e-lectura', 'cliente-exportador': 'e2e-exportador', 'cliente-admin': 'e2e-admin' };

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// El gateway limita a 5 peticiones/s por IP: se espacian las llamadas para no medir el limitador.
let chain = Promise.resolve();
function paced(fn) {
  const run = chain.then(fn);
  chain = run.then(() => sleep(230), () => sleep(230));
  return run;
}

function call(path, { method = 'GET', token, body, headers = {} } = {}) {
  return paced(async () => {
    const h = { ...headers };
    if (token) h.authorization = `Bearer ${token}`;
    if (body !== undefined) h['content-type'] = 'application/json';
    const res = await fetch(`${BASE}${path}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* no es JSON */ }
    return { status: res.status, headers: res.headers, text, json };
  });
}

async function tokenFor(clientId) {
  const res = await call('/v2/auth/token', {
    method: 'POST',
    body: { grant_type: 'client_credentials', client_id: clientId, client_secret: SECRETS[clientId] },
  });
  assert.equal(res.status, 200, `no se pudo obtener token de ${clientId}: ${res.text}`);
  return res.json.access_token;
}

const decode = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function forge(claims, { secret = JWT_SECRET, alg = 'HS256' } = {}) {
  const input = `${b64u({ alg, typ: 'JWT' })}.${b64u(claims)}`;
  const sig = alg === 'none' ? '' : crypto.createHmac('sha256', secret).update(input).digest('base64url');
  return `${input}.${sig}`;
}

const docker = (...args) => execFileSync('docker', [...COMPOSE, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });

test.before(async () => {
  const deadline = Date.now() + 90_000;
  for (;;) {
    try {
      const res = await fetch(`${BASE}/health`);
      if (res.ok) return;
    } catch { /* todavía arrancando */ }
    if (Date.now() > deadline) throw new Error(`el gateway no respondió en ${BASE}/health`);
    await sleep(1000);
  }
});

// ---------------------------------------------------------------------------------------------
test('T1 [R1][R2] con token válido la ruta responde 200; sin token, 401 JSON con WWW-Authenticate: Bearer', async () => {
  const token = await tokenFor('cliente-lectura');
  const claims = decode(token);
  assert.equal(claims.sub, 'cliente-lectura');
  assert.equal(claims.exp - claims.iat, 900, 'el token dura 15 minutos');
  assert.ok(claims.jti && claims.scope === 'search:read audit:read');

  const ok = await call('/v2/search?q=ana', { token });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.stub, 'upstream', 'la petición llegó al servicio');

  const sinToken = await call('/v2/search?q=ana');
  assert.equal(sinToken.status, 401);
  assert.match(sinToken.headers.get('content-type'), /application\/json/);
  assert.match(sinToken.headers.get('www-authenticate'), /^Bearer/);
  assert.equal(sinToken.json.code, 'unauthorized');

  // Cualquier ruta de /v2/ exige token, también las que no existen...
  assert.equal((await call('/v2/no-existe')).status, 401);
  // ...y con token válido pasan a ser un 404 normal.
  assert.equal((await call('/v2/no-existe', { token })).status, 404);

  // El único punto abierto de /v2/ es la emisión del token, y rechaza credenciales malas.
  const mala = await call('/v2/auth/token', { method: 'POST', body: { grant_type: 'client_credentials', client_id: 'cliente-lectura', client_secret: 'mala' } });
  assert.equal(mala.status, 401);
  assert.equal(mala.json.error, 'invalid_client');
});

test('T2 [R2] token vencido, payload alterado, alg none, otra clave y basura → 401 uniforme', async () => {
  const valid = await tokenFor('cliente-lectura');
  const now = Math.floor(Date.now() / 1000);
  const base = { sub: 'cliente-lectura', scope: 'search:read', jti: crypto.randomUUID() };

  const [h, p, s] = valid.split('.');
  const tweaked = `${p.slice(0, -1)}${p.at(-1) === 'A' ? 'B' : 'A'}`;
  const cases = {
    vencido: forge({ ...base, iat: now - 2000, exp: now - 1000 }),
    'payload alterado': `${h}.${tweaked}.${s}`,
    'alg none': forge({ ...base, iat: now, exp: now + 900 }, { alg: 'none' }),
    'otra clave': forge({ ...base, iat: now, exp: now + 900 }, { secret: 'otra-clave-distinta-de-32-caracteres-o-mas' }),
    basura: 'esto.no.es-un-jwt',
  };
  const seen = [];
  for (const [name, token] of Object.entries(cases)) {
    const res = await call('/v2/search', { token });
    assert.equal(res.status, 401, name);
    assert.match(res.headers.get('www-authenticate'), /^Bearer/, name);
    assert.equal(res.json.code, 'unauthorized', name);
    seen.push(`${res.json.error}|${res.headers.get('www-authenticate')}`);
  }
  assert.equal(new Set(seen).size, 1, 'la respuesta no revela por qué falló el token');

  // Control: el mismo token forjado pero bien formado y vigente SÍ pasa (la prueba no es trivial).
  const control = forge({ ...base, iat: now, exp: now + 900 });
  assert.equal((await call('/v2/search', { token: control })).status, 200);
});

test('T3 [R3] con auth-svc detenido las rutas protegidas devuelven 503 JSON (ninguna 200) y el monolito, 200', { timeout: 120_000 }, async () => {
  const token = await tokenFor('cliente-lectura');
  assert.equal((await call('/v2/search', { token })).status, 200, 'antes de la falla funciona');

  docker('stop', 'auth');
  try {
    const statuses = [];
    for (let i = 0; i < 4; i += 1) {
      for (const args of [['/v2/search', { token }], ['/v2/exports', { token }], ['/v2/audit', {}], ['/v2/no-existe', { token }]]) {
        const res = await call(...args);
        statuses.push(res.status);
        assert.equal(res.status, 503, `${args[0]} debe ser 503 con auth-svc caído`);
        assert.match(res.headers.get('content-type'), /application\/json/);
        assert.ok(res.json && res.json.error, 'cuerpo JSON');
      }
    }
    assert.ok(!statuses.includes(200), 'nada pasa sin autenticar');

    // El monolito (/api) y el frontend no dependen de auth-svc.
    assert.equal((await call('/api/health')).status, 200);
    assert.equal((await call('/')).status, 200);
  } finally {
    docker('start', 'auth');
  }

  // Recuperación: con el mismo token (la clave de firma es la misma) vuelve a responder 200.
  const started = Date.now();
  let recovered = false;
  while (Date.now() - started < 60_000) {
    const res = await call('/v2/search', { token });
    if (res.status === 200) { recovered = true; break; }
    await sleep(500);
  }
  assert.ok(recovered, 'el gateway debe recuperarse solo al volver auth-svc');
  console.log(`# recuperación tras reiniciar auth-svc: ${((Date.now() - started) / 1000).toFixed(1)} s`);
});

test('T4 [R4] scope insuficiente → 403 JSON, y un token revocado deja de funcionar en 5 s o menos', { timeout: 60_000 }, async () => {
  const lectura = await tokenFor('cliente-lectura');
  const exportador = await tokenFor('cliente-exportador');
  const admin = await tokenFor('cliente-admin');

  const expectations = [
    [lectura, 'GET', '/v2/search', 200], [lectura, 'GET', '/v2/audit', 200],
    [lectura, 'GET', '/v2/exports', 403], [lectura, 'POST', '/v2/exports', 403],
    [exportador, 'POST', '/v2/exports', 200], [exportador, 'GET', '/v2/exports/abc', 200],
    [exportador, 'GET', '/v2/search', 403], [exportador, 'GET', '/v2/audit', 403],
    [admin, 'GET', '/v2/search', 200], [admin, 'GET', '/v2/audit', 200],
    [admin, 'GET', '/v2/exports', 200], [admin, 'POST', '/v2/exports', 200],
    [lectura, 'GET', '/v2//search', 403], // URI ambigua: se deniega aunque el token tenga search:read
  ];
  for (const [token, method, path, expected] of expectations) {
    const res = await call(path, { method, token, body: method === 'POST' ? {} : undefined });
    assert.equal(res.status, expected, `${method} ${path}`);
    if (expected === 403) {
      assert.match(res.headers.get('content-type'), /application\/json/);
      assert.equal(res.json.code, 'forbidden');
    }
  }

  // Revocación: solo con auth:revoke, y surte efecto en 5 s como máximo.
  const jti = decode(lectura).jti;
  assert.equal((await call('/v2/auth/revoke', { method: 'POST', body: { jti } })).status, 401, 'sin token');
  assert.equal((await call('/v2/auth/revoke', { method: 'POST', token: lectura, body: { jti } })).status, 403, 'sin auth:revoke');
  assert.equal((await call('/v2/search', { token: lectura })).status, 200, 'sigue vigente antes de revocar');

  const revokedAt = Date.now();
  const revoked = await call('/v2/auth/revoke', { method: 'POST', token: admin, body: { jti } });
  assert.equal(revoked.status, 200);
  let rejectedAfter = null;
  while (Date.now() - revokedAt <= 5000) {
    const res = await call('/v2/search', { token: lectura });
    if (res.status === 401) { rejectedAfter = Date.now() - revokedAt; break; }
  }
  assert.ok(rejectedAfter !== null, 'el token revocado debe rechazarse en 5 s o menos');
  console.log(`# token revocado y rechazado tras ${rejectedAfter} ms`);
  assert.equal((await call('/v2/search', { token: admin })).status, 200, 'los demás tokens no se ven afectados');
});

test('T5 [R5] auth-svc expone sus métricas y registra cada decisión en JSON con client_id y jti, sin tokens', async () => {
  const metrics = await (await fetch(`${AUTH_DIRECT}/metrics`)).text();
  const count = (result) => Number((new RegExp(`auth_requests_total\\{result="${result}"\\} (\\d+)`).exec(metrics) || [])[1]);
  assert.ok(count('allowed') >= 1, 'auth_requests_total{result="allowed"}');
  assert.ok(count('no_token') >= 1, 'auth_requests_total{result="no_token"}');
  assert.ok(count('insufficient_scope') >= 1, 'auth_requests_total{result="insufficient_scope"}');
  assert.ok(count('revoked') >= 1, 'auth_requests_total{result="revoked"}');
  assert.match(metrics, /auth_tokens_issued_total [1-9]\d*/);

  const logs = docker('logs', '--no-color', 'auth');
  const lines = logs.split('\n').map((l) => l.replace(/^[^{]*/, '')).filter((l) => l.startsWith('{'));
  const decisions = lines.map((l) => JSON.parse(l)).filter((e) => e.event === 'decision' && e.result === 'allowed');
  assert.ok(decisions.length >= 1, 'hay decisiones en el log');
  for (const d of decisions) {
    assert.ok(d.client_id && d.jti, 'cada decisión lleva client_id y jti');
  }
  assert.ok(!/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./.test(logs), 'el log no contiene ningún JWT');
});
