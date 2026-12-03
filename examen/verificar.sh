#!/usr/bin/env bash
# Escribe examen/resultados/verificacion.json con el estado de R1..R5 según los reportes JUnit
# que dejan `make examen-test` y `make examen-e2e`.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p examen/resultados
node examen/verificar.js examen/resultados/junit-unit.xml examen/resultados/junit-e2e.xml \
  > examen/resultados/verificacion.json

cat examen/resultados/verificacion.json
