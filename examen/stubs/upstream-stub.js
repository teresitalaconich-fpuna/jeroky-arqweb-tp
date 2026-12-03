'use strict';

// Stub para el CI: responde 200 JSON a todo en los puertos 3000 (search, audit, export, frontend)
// y 3001 (monolito, "backend"). Respeta lo único que el gateway necesita de ellos: que existan y
// contesten. Si algo llega hasta aquí es porque el gateway lo dejó pasar.
const http = require('node:http');

function handler(name) {
  return (req, res) => {
    const body = JSON.stringify({ stub: name, method: req.method, path: req.url.split('?')[0] });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(body);
  };
}

http.createServer(handler('upstream')).listen(3000, '0.0.0.0');
http.createServer(handler('monolito')).listen(3001, '0.0.0.0');
console.log(JSON.stringify({ service: 'upstream-stub', ports: [3000, 3001] }));
