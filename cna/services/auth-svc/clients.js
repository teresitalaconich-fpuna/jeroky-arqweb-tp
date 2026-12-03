'use strict';

const crypto = require('node:crypto');
const passwords = require('./passwords');

// Convierte los clientes (con secreto en claro, venido del entorno) en un registro que solo
// conserva el hash bcrypt. También crea un hash "señuelo" para que un client_id inexistente
// tarde lo mismo en rechazarse que uno existente con secreto equivocado.
async function buildRegistry(clients, rounds) {
  const byId = new Map();
  for (const c of clients) {
    byId.set(c.client_id, {
      client_id: c.client_id,
      scopes: [...c.scopes],
      hash: await passwords.hash(c.secret, rounds),
    });
  }
  const decoyHash = await passwords.hash(crypto.randomBytes(16).toString('hex'), rounds);
  return {
    get: (id) => byId.get(id),
    get size() { return byId.size; },
    decoyHash,
  };
}

module.exports = { buildRegistry };
