'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// Clave de firma: AUTH_JWT_SECRET si viene por entorno (mínimo 32 caracteres); si no, se genera
// una vez y se guarda en el volumen /data para que los tokens sigan siendo válidos tras reiniciar.
function loadJwtSecret(env, dataDir) {
  const fromEnv = (env.AUTH_JWT_SECRET || '').trim();
  if (fromEnv) {
    if (fromEnv.length < 32) throw new Error('AUTH_JWT_SECRET debe tener al menos 32 caracteres');
    return fromEnv;
  }
  const file = path.join(dataDir, 'jwt-secret');
  try {
    const stored = fs.readFileSync(file, 'utf8').trim();
    if (stored.length >= 32) return stored;
  } catch {
    // no existe todavía
  }
  const generated = crypto.randomBytes(48).toString('base64url');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(file, generated, { mode: 0o600 });
  return generated;
}

// clients.json define id y scopes (sin secretos); el secreto de cada cliente llega por la
// variable de entorno indicada en "secret_env". Sin secreto, el cliente queda deshabilitado.
function loadClients(env, file) {
  const definition = JSON.parse(fs.readFileSync(file, 'utf8'));
  const clients = [];
  const disabled = [];
  for (const c of definition.clients) {
    const secret = env[c.secret_env];
    if (secret) clients.push({ client_id: c.client_id, scopes: c.scopes, secret });
    else disabled.push(c.client_id);
  }
  return { clients, disabled };
}

function fromEnv(env = process.env) {
  const dataDir = env.AUTH_DATA_DIR || '/data';
  const { clients, disabled } = loadClients(env, env.AUTH_CLIENTS_FILE || path.join(__dirname, 'clients.json'));
  return {
    port: Number(env.PORT || 3000),
    dataDir,
    jwtSecret: loadJwtSecret(env, dataDir),
    tokenTtl: Number(env.AUTH_TOKEN_TTL_SECONDS || 900), // 15 minutos
    bcryptRounds: Number(env.BCRYPT_ROUNDS || 10),
    clients,
    disabledClients: disabled,
  };
}

module.exports = { fromEnv, loadJwtSecret, loadClients };
