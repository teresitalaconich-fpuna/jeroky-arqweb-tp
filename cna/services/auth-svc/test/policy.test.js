'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { requiredScope } = require('../policy');

const scope = (m, u) => requiredScope(m, u);

test('[R4] cada ruta de /v2 exige el scope documentado', () => {
  assert.deepEqual(scope('GET', '/v2/search?q=ana'), { type: 'scope', scope: 'search:read' });
  assert.deepEqual(scope('GET', '/v2/audit'), { type: 'scope', scope: 'audit:read' });
  assert.deepEqual(scope('POST', '/v2/exports'), { type: 'scope', scope: 'export:write' });
  assert.deepEqual(scope('GET', '/v2/exports'), { type: 'scope', scope: 'export:read' });
  assert.deepEqual(scope('GET', '/v2/exports/42'), { type: 'scope', scope: 'export:read' });
  assert.deepEqual(scope('POST', '/v2/auth/revoke'), { type: 'scope', scope: 'auth:revoke' });
});

test('[R4] un método de escritura sobre un recurso de solo lectura exige un scope que nadie tiene', () => {
  assert.deepEqual(scope('POST', '/v2/search'), { type: 'scope', scope: 'search:write' });
  assert.deepEqual(scope('DELETE', '/v2/exports/42'), { type: 'scope', scope: 'export:write' });
});

test('[R2] una ruta desconocida bajo /v2 solo exige un token válido', () => {
  assert.deepEqual(scope('GET', '/v2/lo-que-sea'), { type: 'any' });
});

test('[R4] URIs ambiguas (%, //, .., \\) y rutas fuera de /v2 se deniegan', () => {
  for (const uri of ['/v2/exports/../search', '/v2//search', '/v2/%73earch', '/v2/exports/%2e%2e/search', '/v2/exports\\x', '/api/users', '/v2']) {
    assert.equal(scope('GET', uri).type, 'deny', uri);
  }
});

test('[R4] sin método o sin URI no hay manera de eludir la política', () => {
  assert.equal(scope(undefined, undefined).type, 'deny');
  assert.deepEqual(scope(undefined, '/v2/search'), { type: 'scope', scope: 'search:write' });
});
