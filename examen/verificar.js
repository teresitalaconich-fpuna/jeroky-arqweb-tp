#!/usr/bin/env node
'use strict';

// Lee los reportes JUnit (unitarias + e2e) y produce un objeto por requisito:
//   {"id": "R2", "resultado": "pasa|falla", "detalle": "..."}
// Una prueba cuenta para un requisito si su nombre lleva la etiqueta [R#]. Un requisito "pasa"
// solo si tiene al menos una prueba y ninguna falló; sin pruebas, "falla" (no se da por hecho).
const fs = require('node:fs');

const REQUISITOS = ['R1', 'R2', 'R3', 'R4', 'R5'];
const entities = { '&quot;': '"', '&apos;': "'", '&#39;': "'", '&lt;': '<', '&gt;': '>', '&amp;': '&' };
const decode = (s) => s.replace(/&(quot|apos|#39|lt|gt|amp);/g, (m) => entities[m]);

function readCases(file) {
  if (!fs.existsSync(file)) return { cases: [], missing: true };
  const xml = fs.readFileSync(file, 'utf8');
  const cases = [];
  const re = /<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g;
  for (let m = re.exec(xml); m; m = re.exec(xml)) {
    const name = /\bname="([^"]*)"/.exec(m[1]);
    if (!name) continue;
    const body = m[2] || '';
    cases.push({ name: decode(name[1]), failed: /<failure\b|<error\b/.test(body), skipped: /<skipped\b/.test(body) });
  }
  return { cases, missing: false };
}

const files = process.argv.slice(2);
const all = [];
const absent = [];
for (const f of files) {
  const { cases, missing } = readCases(f);
  if (missing) absent.push(f);
  all.push(...cases);
}

const resultado = REQUISITOS.map((id) => {
  const tag = `[${id}]`;
  const related = all.filter((c) => c.name.includes(tag) && !c.skipped);
  const failed = related.filter((c) => c.failed);
  if (related.length === 0) {
    return { id, resultado: 'falla', detalle: `sin pruebas etiquetadas ${tag}${absent.length ? ` (faltan reportes: ${absent.join(', ')})` : ''}` };
  }
  if (failed.length > 0) {
    return { id, resultado: 'falla', detalle: `${failed.length} de ${related.length} pruebas fallan: ${failed.map((c) => c.name).join(' | ')}` };
  }
  return { id, resultado: 'pasa', detalle: `${related.length} pruebas OK` };
});

process.stdout.write(`${JSON.stringify(resultado, null, 2)}\n`);
