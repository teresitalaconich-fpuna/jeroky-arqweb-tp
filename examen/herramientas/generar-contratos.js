#!/usr/bin/env node
'use strict';

// Genera en examen/contratos/ una copia de los contratos OpenAPI del TP II (search, audit, export)
// con securitySchemes y el scope de cada operación. El scope sale de policy.js, la misma función
// que usa auth-svc para decidir, así el contrato no puede divergir del código.
//
// Uso: node examen/herramientas/generar-contratos.js [--src cna/contracts] [--out examen/contratos]
const fs = require('node:fs');
const path = require('node:path');
const { requiredScope } = require('../../cna/services/auth-svc/policy');

const args = process.argv.slice(2);
const opt = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);
const SRC = path.resolve(opt('--src', path.join(__dirname, '../../cna/contracts')));
const OUT = path.resolve(opt('--out', path.join(__dirname, '../contratos')));
const FILES = ['search.openapi.json', 'audit.openapi.json', 'export.openapi.json'];
const METHODS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch'];

const errorBody = { content: { 'application/json': { schema: { $ref: '#/components/schemas/GatewayError' } } } };
const RESPONSES = {
  401: {
    description: 'Token ausente, vencido, con firma inválida, alg none o revocado. Mismo cuerpo y cabecera en todos los casos.',
    headers: { 'WWW-Authenticate': { schema: { type: 'string', example: 'Bearer realm="api-v2"' } } },
    ...errorBody,
  },
  403: { description: 'Token válido pero sin el scope requerido.', ...errorBody },
  503: { description: 'auth-svc no responde: la petición se rechaza (nunca pasa sin autenticar).', ...errorBody },
};
const GATEWAY_ERROR = {
  type: 'object',
  required: ['error'],
  properties: {
    error: { type: 'string' },
    code: { type: 'string', enum: ['unauthorized', 'forbidden'] },
    request_id: { type: 'string' },
  },
};

function basePath(spec) {
  const url = spec.servers && spec.servers[0] && spec.servers[0].url;
  if (!url) return '';
  try { return new URL(url, 'http://x').pathname.replace(/\/$/, ''); } catch { return ''; }
}

function patch(spec) {
  spec.components = spec.components || {};
  spec.components.securitySchemes = {
    ...(spec.components.securitySchemes || {}),
    bearerAuth: {
      type: 'http',
      scheme: 'bearer',
      bearerFormat: 'JWT',
      description: 'JWT HS256 obtenido en POST /v2/auth/token. El gateway lo valida con auth-svc en cada petición.',
    },
  };
  spec.components.schemas = { ...(spec.components.schemas || {}), GatewayError: GATEWAY_ERROR };
  const base = basePath(spec);
  const touched = [];

  for (const [route, item] of Object.entries(spec.paths || {})) {
    const full = route.startsWith('/v2') ? route : `${base}${route}`;
    for (const method of METHODS) {
      const op = item[method];
      if (!op) continue;
      const rule = requiredScope(method.toUpperCase(), full);
      if (rule.type === 'scope') {
        op.security = [{ bearerAuth: [rule.scope] }];
        op['x-required-scope'] = rule.scope;
      } else {
        op.security = [{ bearerAuth: [] }];
      }
      op.responses = op.responses || {};
      for (const code of ['401', '403', '503']) {
        if (code === '403' && rule.type !== 'scope') continue;
        if (!op.responses[code]) op.responses[code] = RESPONSES[code];
      }
      touched.push(`${method.toUpperCase()} ${full} -> ${rule.type === 'scope' ? rule.scope : rule.type}`);
    }
  }
  return touched;
}

fs.mkdirSync(OUT, { recursive: true });
for (const file of FILES) {
  const source = path.join(SRC, file);
  if (!fs.existsSync(source)) { console.error(`no existe ${source}`); process.exitCode = 1; continue; }
  const spec = JSON.parse(fs.readFileSync(source, 'utf8'));
  const touched = patch(spec);
  fs.writeFileSync(path.join(OUT, file), `${JSON.stringify(spec, null, 2)}\n`);
  console.log(`${file}: ${touched.length} operaciones\n  ${touched.join('\n  ')}`);
}
