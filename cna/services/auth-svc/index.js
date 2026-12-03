'use strict';

const path = require('node:path');
const { fromEnv } = require('./config');
const { buildRegistry } = require('./clients');
const { RevocationStore } = require('./revocations');
const { createMetrics } = require('./metrics');
const { createLogger } = require('./logger');
const { createApp } = require('./app');

async function main() {
  const log = createLogger();
  const config = fromEnv(process.env);
  const registry = await buildRegistry(config.clients, config.bcryptRounds);
  config.clients = undefined; // los secretos en claro no se conservan: solo los hashes

  const revocations = new RevocationStore({ file: path.join(config.dataDir, 'revocations.json') });
  const metrics = createMetrics({ revokedSize: () => revocations.size });
  const server = createApp({ config, registry, revocations, metrics, log });

  server.listen(config.port, '0.0.0.0', () => {
    log({ event: 'listening', port: config.port, clients: registry.size, disabled_clients: config.disabledClients });
  });

  const shutdown = () => server.close(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

main().catch((err) => {
  process.stderr.write(`auth-svc no pudo iniciar: ${err.message}\n`);
  process.exit(1);
});
