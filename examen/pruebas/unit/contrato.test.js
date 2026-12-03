'use strict';

// Prueba de contrato: los OpenAPI de examen/contratos deben declarar exactamente el scope que
// auth-svc exige (policy.js) y las respuestas 401/403/503 que el gateway produce.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { requiredScope } = require('../../../cna/services/auth-svc/policy');

const DIR = path.join(__dirname, '../../contratos');
const METHODS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch'];
const files = fs.readdirSync(DIR).filter((f) => f.endsWith('.openapi.json'));

test('[R2] hay contratos OpenAPI con securitySchemes bearerAuth (JWT)', () => {
  assert.ok(files.includes('auth.openapi.json'), 'falta auth.openapi.json');
  for (const f of files) {
    const spec = JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8'));
    const scheme = spec.components && spec.components.securitySchemes && spec.components.securitySchemes.bearerAuth;
    assert.ok(scheme, `${f}: falta components.securitySchemes.bearerAuth`);
    assert.equal(scheme.type, 'http');
    assert.equal(scheme.scheme, 'bearer');
    assert.equal(scheme.bearerFormat, 'JWT');
  }
});

test('[R4] cada operación de /v2 declara el scope que exige policy.js', () => {
  let checked = 0;
  for (const f of files) {
    const spec = JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8'));
    const prefix = (spec.servers && spec.servers[0] && (() => { try { return new URL(spec.servers[0].url, 'http://x').pathname.replace(/\/$/, ''); } catch { return ''; } })()) || '';
    for (const [route, item] of Object.entries(spec.paths)) {
      const full = route.startsWith('/') && (route.startsWith('/v2') || route.startsWith('/internal')) ? route : `${prefix}${route}`;
      if (!full.startsWith('/v2')) continue;
      for (const method of METHODS) {
        const op = item[method];
        if (!op) continue;
        const label = `${f}: ${method.toUpperCase()} ${full}`;
        if (full === '/v2/auth/token') {
          assert.deepEqual(op.security, [], `${label} debe ser público`);
          checked += 1;
          continue;
        }
        const rule = requiredScope(method.toUpperCase(), full);
        assert.notEqual(rule.type, 'deny', label);
        const declared = (op.security || []).flatMap((s) => s.bearerAuth || []);
        if (rule.type === 'scope') {
          assert.equal(op['x-required-scope'], rule.scope, `${label}: x-required-scope`);
          assert.deepEqual(declared, [rule.scope], `${label}: security`);
          assert.ok(op.responses['403'], `${label}: falta la respuesta 403`);
        } else {
          assert.ok((op.security || []).some((s) => 'bearerAuth' in s), `${label}: debe exigir bearerAuth`);
        }
        assert.ok(op.responses['401'], `${label}: falta la respuesta 401`);
        assert.ok(op.responses['503'], `${label}: falta la respuesta 503`);
        checked += 1;
      }
    }
  }
  assert.ok(checked >= 2, 'no se verificó ninguna operación');
});

test('[R4] los scopes del contrato existen en clients.json y los tres clientes tienen combinaciones distintas', () => {
  const clients = JSON.parse(fs.readFileSync(path.join(__dirname, '../../../cna/services/auth-svc/clients.json'), 'utf8')).clients;
  assert.ok(clients.length >= 3);
  const combos = new Set(clients.map((c) => [...c.scopes].sort().join(',')));
  assert.equal(combos.size, clients.length, 'combinaciones de scopes repetidas');
  const all = new Set(clients.flatMap((c) => c.scopes));
  for (const s of ['search:read', 'audit:read', 'export:write', 'export:read']) assert.ok(all.has(s), s);
});
