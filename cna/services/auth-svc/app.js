'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('./jwt');
const passwords = require('./passwords');
const { requiredScope } = require('./policy');

const MAX_BODY_BYTES = 4096;
const BEARER = /^Bearer +([A-Za-z0-9._-]+)$/i;
const JTI_FORMAT = /^[A-Za-z0-9_-]{8,64}$/;

function createApp({ config, registry, revocations, metrics, log, now = () => Math.floor(Date.now() / 1000) }) {
  // ---- utilidades de respuesta -------------------------------------------------------------
  function send(res, status, body, headers = {}) {
    const payload = body === undefined ? '' : JSON.stringify(body);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload),
      ...headers,
    });
    res.end(payload);
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) throw Object.assign(new Error('too_large'), { status: 413 });
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async function readParams(req) {
    const body = await readBody(req);
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type === 'application/json') {
      const value = JSON.parse(body);
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid_body');
      return value;
    }
    if (type === 'application/x-www-form-urlencoded') return Object.fromEntries(new URLSearchParams(body));
    throw new Error('unsupported_content_type');
  }

  // ---- decisiones: métrica + log JSON (nunca el token) -------------------------------------
  function record(req, { result, status, claims = null, reason, jti, extra = {} }) {
    metrics.requests.inc(result);
    log({
      level: status >= 400 ? 'warn' : 'info',
      event: 'decision',
      result,
      status,
      reason,
      client_id: claims ? claims.sub : null,
      jti: jti !== undefined ? jti : claims ? claims.jti : null,
      method: req.headers['x-original-method'] || req.method,
      path: String(req.headers['x-original-uri'] || req.url).split('?')[0],
      request_id: req.headers['x-request-id'] || null,
      ...extra,
    });
  }

  // ---- autenticación del portador ----------------------------------------------------------
  function authenticate(req) {
    const header = req.headers.authorization;
    if (!header) return { ok: false, result: 'no_token' };
    const match = BEARER.exec(header);
    if (!match) return { ok: false, result: 'invalid_token', reason: 'malformed' };
    try {
      const claims = jwt.verify(match[1], config.jwtSecret, { now: now() });
      if (revocations.isRevoked(claims.jti)) return { ok: false, result: 'revoked', claims };
      return { ok: true, claims };
    } catch (err) {
      if (!(err instanceof jwt.TokenError)) throw err;
      return {
        ok: false,
        result: err.reason === 'expired' ? 'expired' : 'invalid_token',
        reason: err.reason,
        claims: err.claims,
      };
    }
  }

  const scopesOf = (claims) => claims.scope.split(' ').filter(Boolean);

  // ---- GET /internal/validate (lo llama el gateway con auth_request) ------------------------
  function handleValidate(req, res) {
    const auth = authenticate(req);
    if (!auth.ok) {
      record(req, { result: auth.result, status: 401, claims: auth.claims, reason: auth.reason });
      return send(res, 401, { error: 'unauthorized' });
    }
    const { claims } = auth;
    const rule = requiredScope(req.headers['x-original-method'], req.headers['x-original-uri']);
    const denied = rule.type === 'deny' ||
      (rule.type === 'scope' && !scopesOf(claims).includes(rule.scope));
    if (denied) {
      record(req, { result: 'insufficient_scope', status: 403, claims, reason: rule.reason || `requires ${rule.scope}` });
      return send(res, 403, { error: 'forbidden' });
    }
    record(req, { result: 'allowed', status: 204, claims });
    res.writeHead(204, { 'X-Auth-Client': claims.sub, 'X-Auth-Jti': claims.jti, 'X-Auth-Scope': claims.scope });
    return res.end();
  }

  // ---- POST /v2/auth/token -----------------------------------------------------------------
  function clientCredentials(req, params) {
    if (params.client_id && params.client_secret) return [params.client_id, params.client_secret];
    const basic = /^Basic +([A-Za-z0-9+/=]+)$/i.exec(req.headers.authorization || '');
    if (basic) {
      const decoded = Buffer.from(basic[1], 'base64').toString('utf8');
      const i = decoded.indexOf(':');
      if (i > 0) return [decoded.slice(0, i), decoded.slice(i + 1)];
    }
    return [params.client_id, params.client_secret];
  }

  async function handleToken(req, res) {
    const noStore = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };
    let params;
    try {
      params = await readParams(req);
    } catch (err) {
      if (err.status === 413) return send(res, 413, { error: 'invalid_request' }, noStore);
      record(req, { result: 'bad_request', status: 400, reason: err.message });
      return send(res, 400, { error: 'invalid_request' }, noStore);
    }

    const [clientId, clientSecret] = clientCredentials(req, params);
    const validShape = typeof clientId === 'string' && typeof clientSecret === 'string' &&
      clientId.length > 0 && clientId.length <= 128 && clientSecret.length > 0 && clientSecret.length <= 256;
    if (!validShape || params.grant_type !== 'client_credentials') {
      record(req, { result: 'bad_request', status: 400, reason: validShape ? 'unsupported_grant_type' : 'missing_credentials' });
      return send(res, 400, { error: params.grant_type && params.grant_type !== 'client_credentials' ? 'unsupported_grant_type' : 'invalid_request' }, noStore);
    }

    const client = registry.get(clientId);
    const matches = await passwords.compare(clientSecret, client ? client.hash : registry.decoyHash);
    if (!client || !matches) {
      record(req, { result: 'bad_credentials', status: 401, reason: client ? 'wrong_secret' : 'unknown_client', extra: { client_id: clientId.slice(0, 64) } });
      return send(res, 401, { error: 'invalid_client' }, { ...noStore, 'WWW-Authenticate': 'Basic realm="auth-svc"' });
    }

    let granted = client.scopes;
    if (params.scope !== undefined) {
      const wanted = String(params.scope).split(' ').filter(Boolean);
      if (!wanted.every((s) => client.scopes.includes(s))) {
        record(req, { result: 'bad_request', status: 400, claims: { sub: client.client_id, jti: null }, reason: 'invalid_scope' });
        return send(res, 400, { error: 'invalid_scope' }, noStore);
      }
      granted = wanted;
    }

    const iat = now();
    const claims = { sub: client.client_id, scope: granted.join(' '), iat, exp: iat + config.tokenTtl, jti: crypto.randomUUID() };
    metrics.issued.inc();
    record(req, { result: 'token_issued', status: 200, claims });
    return send(res, 200, {
      access_token: jwt.sign(claims, config.jwtSecret),
      token_type: 'Bearer',
      expires_in: config.tokenTtl,
      scope: claims.scope,
    }, noStore);
  }

  // ---- POST /v2/auth/revoke ----------------------------------------------------------------
  // Comprueba por sí mismo el token y el scope auth:revoke: no confía en que el gateway ya lo hizo.
  async function handleRevoke(req, res) {
    const auth = authenticate(req);
    if (!auth.ok) {
      record(req, { result: auth.result, status: 401, claims: auth.claims, reason: auth.reason });
      return send(res, 401, { error: 'unauthorized' });
    }
    if (!scopesOf(auth.claims).includes('auth:revoke')) {
      record(req, { result: 'insufficient_scope', status: 403, claims: auth.claims, reason: 'requires auth:revoke' });
      return send(res, 403, { error: 'forbidden' });
    }
    let params;
    try {
      params = await readParams(req);
    } catch (err) {
      record(req, { result: 'bad_request', status: 400, claims: auth.claims, reason: err.message });
      return send(res, 400, { error: 'invalid_request' });
    }
    if (typeof params.jti !== 'string' || !JTI_FORMAT.test(params.jti)) {
      record(req, { result: 'bad_request', status: 400, claims: auth.claims, reason: 'invalid_jti' });
      return send(res, 400, { error: 'invalid_request' });
    }
    // Un token emitido ahora vive como máximo tokenTtl; se recuerda un minuto de margen.
    revocations.revoke(params.jti, now() + config.tokenTtl + 60);
    record(req, { result: 'revoke_ok', status: 200, claims: auth.claims, jti: params.jti, extra: { actor_jti: auth.claims.jti } });
    return send(res, 200, { jti: params.jti, revoked: true });
  }

  // ---- enrutado ----------------------------------------------------------------------------
  const server = http.createServer(async (req, res) => {
    try {
      const path = req.url.split('?')[0];
      if (req.method === 'GET' && path === '/health') return send(res, 200, { status: 'ok', service: 'auth-svc' });
      if (req.method === 'GET' && path === '/readyz') {
        return registry.size > 0 ? send(res, 200, { status: 'ready' }) : send(res, 503, { status: 'sin clientes' });
      }
      if (req.method === 'GET' && path === '/metrics') {
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        return res.end(metrics.render());
      }
      if (req.method === 'GET' && path === '/internal/validate') return handleValidate(req, res);
      if (path.startsWith('/internal/not-found')) return send(res, 404, { error: 'Ruta inexistente' });
      if (req.method === 'POST' && path === '/v2/auth/token') return await handleToken(req, res);
      if (req.method === 'POST' && path === '/v2/auth/revoke') return await handleRevoke(req, res);
      return send(res, 404, { error: 'Ruta inexistente' });
    } catch (err) {
      log({ level: 'error', event: 'unhandled_error', message: err.message });
      if (!res.headersSent) send(res, 500, { error: 'internal_error' });
      else res.end();
    }
  });
  return server;
}

module.exports = { createApp };
