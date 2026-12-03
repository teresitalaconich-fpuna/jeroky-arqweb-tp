'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const jwt = require('../jwt');

const SECRET = 'secreto-de-prueba-con-mas-de-32-caracteres-xyz';
const NOW = 1_700_000_000;
const claims = (over = {}) => ({ sub: 'c1', scope: 'search:read', iat: NOW, exp: NOW + 900, jti: 'abc-123', ...over });
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

test('[R1] firma y verifica un JWT HS256 con los claims esperados', () => {
  const token = jwt.sign(claims(), SECRET);
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
  assert.deepEqual(header, { alg: 'HS256', typ: 'JWT' });
  assert.deepEqual(jwt.verify(token, SECRET, { now: NOW }), claims());
});

test('[R2] un token vencido se rechaza como expired', () => {
  const token = jwt.sign(claims(), SECRET);
  assert.throws(() => jwt.verify(token, SECRET, { now: NOW + 901 }), (e) => e.reason === 'expired' && e.claims.jti === 'abc-123');
  assert.throws(() => jwt.verify(token, SECRET, { now: NOW + 900 }), (e) => e.reason === 'expired');
});

test('[R2] un byte alterado en el payload invalida la firma', () => {
  const [h, p, s] = jwt.sign(claims(), SECRET).split('.');
  const tampered = `${h}.${b64u({ ...claims(), scope: 'export:write' })}.${s}`;
  assert.notEqual(p, tampered.split('.')[1]);
  assert.throws(() => jwt.verify(tampered, SECRET, { now: NOW }), (e) => e.reason === 'bad_signature');
});

test('[R2] alg none y otros algoritmos se rechazan aunque la firma "cuadre"', () => {
  const none = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u(claims())}.`;
  assert.throws(() => jwt.verify(none, SECRET, { now: NOW }), (e) => e.reason === 'bad_alg');

  const hs512Header = b64u({ alg: 'HS512', typ: 'JWT' });
  const payload = b64u(claims());
  const sig = crypto.createHmac('sha512', SECRET).update(`${hs512Header}.${payload}`).digest('base64url');
  assert.throws(() => jwt.verify(`${hs512Header}.${payload}.${sig}`, SECRET, { now: NOW }), (e) => e.reason === 'bad_alg');
});

test('[R2] firma con otra clave, basura y claims incompletos se rechazan', () => {
  assert.throws(() => jwt.verify(jwt.sign(claims(), 'otra-clave-distinta-de-32-caracteres-o-mas'), SECRET, { now: NOW }), (e) => e.reason === 'bad_signature');
  for (const junk of ['', 'a.b', 'a.b.c.d', 'no-es-un-token', undefined, null, 42]) {
    assert.throws(() => jwt.verify(junk, SECRET, { now: NOW }), jwt.TokenError);
  }
  const { jti, ...sinJti } = claims();
  assert.throws(() => jwt.verify(jwt.sign(sinJti, SECRET), SECRET, { now: NOW }), (e) => e.reason === 'bad_claims');
});
