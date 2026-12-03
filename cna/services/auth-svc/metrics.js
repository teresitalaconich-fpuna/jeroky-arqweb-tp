'use strict';

// Métricas en formato de texto de Prometheus, sin dependencias.
class Counter {
  constructor(name, help, labelName = null, labelValues = []) {
    this.name = name;
    this.help = help;
    this.labelName = labelName;
    this.values = new Map();
    if (labelName) labelValues.forEach((v) => this.values.set(v, 0));
    else this.values.set('', 0);
  }

  inc(label = '') {
    this.values.set(label, (this.values.get(label) || 0) + 1);
  }

  render() {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} counter`];
    for (const [label, value] of this.values) {
      const suffix = this.labelName ? `{${this.labelName}="${String(label).replace(/["\\\n]/g, '_')}"}` : '';
      lines.push(`${this.name}${suffix} ${value}`);
    }
    return lines.join('\n');
  }
}

class Gauge {
  constructor(name, help, read) {
    this.name = name;
    this.help = help;
    this.read = read;
  }

  render() {
    return [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} gauge`, `${this.name} ${this.read()}`].join('\n');
  }
}

// Resultados posibles de auth_requests_total{result}. Se inicializan en 0 para que la serie exista.
const RESULTS = [
  'allowed', 'no_token', 'invalid_token', 'expired', 'revoked', 'insufficient_scope',
  'token_issued', 'bad_credentials', 'bad_request', 'revoke_ok',
];

function createMetrics({ revokedSize }) {
  const requests = new Counter(
    'auth_requests_total',
    'Peticiones atendidas por auth-svc, por resultado (validaciones, emisiones y revocaciones).',
    'result',
    RESULTS,
  );
  const issued = new Counter('auth_tokens_issued_total', 'Tokens JWT emitidos.');
  const revoked = new Gauge('auth_revoked_tokens', 'Tokens revocados que todavía podrían estar vigentes.', revokedSize);
  const all = [requests, issued, revoked];
  return { requests, issued, revoked, render: () => `${all.map((m) => m.render()).join('\n')}\n` };
}

module.exports = { createMetrics, RESULTS };
