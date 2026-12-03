'use strict';

// Lista de jti revocados. En memoria, con persistencia opcional en un archivo JSON
// (volumen /data) para que sobreviva a un reinicio. Cada entrada caduca sola: un token
// no puede vivir más que su TTL, así que no hace falta recordar la revocación más tiempo.
const fs = require('node:fs');
const path = require('node:path');

class RevocationStore {
  constructor({ file = null, now = () => Math.floor(Date.now() / 1000) } = {}) {
    this.file = file;
    this.now = now;
    this.entries = new Map(); // jti -> epoch (s) hasta el que se recuerda
    this.#load();
  }

  #load() {
    if (!this.file) return;
    try {
      const data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      for (const [jti, until] of Object.entries(data)) {
        if (Number.isInteger(until) && until > this.now()) this.entries.set(jti, until);
      }
    } catch {
      // sin archivo o ilegible: se arranca vacío
    }
  }

  #persist() {
    if (!this.file) return;
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(this.entries)), { mode: 0o600 });
      fs.renameSync(tmp, this.file);
    } catch {
      // la revocación sigue vigente en memoria aunque no se pueda escribir el disco
    }
  }

  revoke(jti, untilEpochSeconds) {
    this.purge();
    this.entries.set(jti, untilEpochSeconds);
    this.#persist();
  }

  isRevoked(jti) {
    const until = this.entries.get(jti);
    if (until === undefined) return false;
    if (until <= this.now()) {
      this.entries.delete(jti);
      return false;
    }
    return true;
  }

  purge() {
    const now = this.now();
    for (const [jti, until] of this.entries) if (until <= now) this.entries.delete(jti);
  }

  get size() {
    this.purge();
    return this.entries.size;
  }
}

module.exports = { RevocationStore };
