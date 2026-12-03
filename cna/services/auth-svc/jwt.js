'use strict';

// JWT HS256 mínimo con módulos nativos de Node. Solo acepta alg=HS256: cualquier otro
// valor (incluido "none") se rechaza antes de mirar la firma.
const crypto = require('node:crypto');

class TokenError extends Error {
  constructor(reason, claims = null) {
    super(reason);
    this.reason = reason;
    this.claims = claims; // solo se completa si la firma era válida (p. ej. token vencido)
  }
}

const b64u = (value) => Buffer.from(value).toString('base64url');

function sign(claims, secret) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const signature = crypto.createHmac('sha256', secret).update(input).digest('base64url');
  return `${input}.${signature}`;
}

function parseJson(segment) {
  try {
    const value = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function verify(token, secret, { now = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof token !== 'string' || token.length === 0 || token.length > 4096) {
    throw new TokenError('malformed');
  }
  const parts = token.split('.');
  if (parts.length !== 3) throw new TokenError('malformed');
  const [h, p, s] = parts;

  const header = parseJson(h);
  if (!header) throw new TokenError('malformed');
  if (header.alg !== 'HS256') throw new TokenError('bad_alg');

  const expected = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest();
  const given = Buffer.from(s, 'base64url');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new TokenError('bad_signature');
  }

  const claims = parseJson(p);
  if (!claims) throw new TokenError('malformed');
  const { sub, scope, iat, exp, jti } = claims;
  if (typeof sub !== 'string' || !sub || typeof jti !== 'string' || !jti ||
      typeof scope !== 'string' || !Number.isInteger(iat) || !Number.isInteger(exp)) {
    throw new TokenError('bad_claims');
  }
  if (exp <= now) throw new TokenError('expired', claims);
  if (iat > now + 60) throw new TokenError('bad_claims');
  return claims;
}

module.exports = { sign, verify, TokenError };
