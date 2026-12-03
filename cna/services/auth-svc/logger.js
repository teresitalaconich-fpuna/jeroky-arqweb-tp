'use strict';

// Logs JSON, una línea por evento. Nunca recibe el token: los llamadores pasan client_id y jti.
function createLogger(write = (line) => process.stdout.write(`${line}\n`)) {
  return (fields) => {
    write(JSON.stringify({ ts: new Date().toISOString(), level: 'info', service: 'auth-svc', ...fields }));
  };
}

module.exports = { createLogger };
