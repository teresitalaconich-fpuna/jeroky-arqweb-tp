'use strict';

// Política de autorización: qué scope exige cada petición a /v2/*.
// El gateway reenvía el método y la URI originales; aquí se decide. Es la única fuente de verdad
// (el contrato OpenAPI de examen/contratos se verifica contra esta función en las pruebas).
//
// Regla: recurso conocido + método de lectura (GET/HEAD/OPTIONS) -> "<recurso>:read";
//        recurso conocido + cualquier otro método -> "<recurso>:write" (por defecto se deniega
//        si nadie tiene ese scope, p. ej. search:write).
//        recurso desconocido bajo /v2 -> basta un token válido (el gateway responderá 404).
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const RESOURCES = { search: 'search', audit: 'audit', exports: 'export' };

// URIs ambiguas: nginx normaliza %xx, "//" y ".." al elegir la ubicación, así que si la URI
// cruda difiere de la normalizada se deniega (evita usar un token de un recurso en otro).
const SUSPICIOUS = /%|\\|\/\/|\/\.{1,2}(\/|$)/;

function requiredScope(method, rawUri) {
  const verb = String(method || '').toUpperCase();
  const path = String(rawUri || '').split('?')[0].split('#')[0];

  if (!path.startsWith('/v2/')) return { type: 'deny', reason: 'outside_api' };
  if (SUSPICIOUS.test(path)) return { type: 'deny', reason: 'suspicious_path' };

  const segments = path.split('/').filter(Boolean); // ['v2', 'search', ...]
  const resource = segments[1];

  if (resource === 'auth') {
    if (segments.length === 3 && segments[2] === 'revoke' && verb === 'POST') {
      return { type: 'scope', scope: 'auth:revoke' };
    }
    return { type: 'any' };
  }

  const base = RESOURCES[resource];
  if (!base) return { type: 'any' };
  return { type: 'scope', scope: `${base}:${SAFE_METHODS.has(verb) ? 'read' : 'write'}` };
}

module.exports = { requiredScope, RESOURCES, SAFE_METHODS };
