#!/usr/bin/env bash
# EX-C-E1 — evidencia en la VM de la variante C (JWT en el gateway).
# Ejecutar EN LA VM, con el stack arriba y el sitio arqui.local instalado:
#   cd ~/jeroky-arqweb-tp2
#   bash examen/evidencias/EX-C-E1-medir.sh 2>&1 | tee examen/evidencias/EX-C-E1-salida.txt
# Dura ~3 minutos. Los pasos A, B y C se pueden correr por separado: bash ... A|B|C
set -u

HOST=${HOST:-arqui.local}
GW="https://$HOST"
RES=(--resolve "$HOST:443:127.0.0.1")
AUTH=${AUTH:-http://127.0.0.1:3105}          # auth-svc (puerto publicado solo en loopback)
DIRECT=${DIRECT:-http://127.0.0.1:3103}      # search-svc directo, sin gateway ni validación
CONT=${CONT:-cna-arqui-auth-1}
S_LEC=${AUTH_SECRET_LECTURA:-lab-lectura-cambiar}
S_EXP=${AUTH_SECRET_EXPORTADOR:-lab-exportador-cambiar}
S_ADM=${AUTH_SECRET_ADMIN:-lab-admin-cambiar}
PAUSA=0.25     # el gateway limita a 5 r/s por IP: se pacea para no medir 429

token() {  # token <client_id> <secret>  -> imprime el access_token
  curl -s -X POST "$AUTH/v2/auth/token" -H 'content-type: application/json' \
    -d "{\"grant_type\":\"client_credentials\",\"client_id\":\"$1\",\"client_secret\":\"$2\"}" \
    | sed -E 's/.*"access_token":"([^"]+)".*/\1/'
}
claim() {  # claim <jwt> <campo>
  python3 - "$1" "$2" <<'PY'
import sys, json, base64
p = sys.argv[1].split('.')[1]
p += '=' * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p)).get(sys.argv[2], ''))
PY
}
llamada() {  # llamada <n> <descripción> <client_id|-> <jti|-> -- <args de curl...>
  local n=$1 desc=$2 cid=$3 jti=$4; shift 5
  echo
  echo "### [$n] $desc"
  echo "client_id=$cid  jti=$jti"
  echo "\$ curl -sk -i ${*}"
  curl -sk -i "${RES[@]}" "$@" | head -n 14
  echo
  sleep "$PAUSA"
}
p95() {  # lee tiempos (s) por stdin -> n, p50, p95 y máximo en ms
  sort -n | awk '{a[NR]=$1} END{i=int(0.95*NR); if(i<0.95*NR)i++; j=int(0.5*NR); if(j<0.5*NR)j++;
    printf "n=%d  p50=%.1f ms  p95=%.1f ms  max=%.1f ms\n", NR, a[j]*1000, a[i]*1000, a[NR]*1000}'
}
medir() {  # medir <etiqueta> <url> [curl args...]
  local et=$1 url=$2; shift 2
  local tmp; tmp=$(mktemp)
  for i in 1 2 3; do curl -sk "${RES[@]}" -o /dev/null "$@" "$url"; sleep "$PAUSA"; done   # calentamiento
  local malos=0 code
  for i in $(seq 1 100); do
    code=$(curl -sk "${RES[@]}" -o /dev/null -w '%{time_total} %{http_code}\n' "$@" "$url" | tee -a "$tmp.raw" | awk '{print $2}')
    [ "$code" = 200 ] || malos=$((malos+1))
    sleep "$PAUSA"
  done
  awk '{print $1}' "$tmp.raw" > "$tmp"
  echo "$et -> $(p95 < "$tmp")  (respuestas no-200: $malos)"
  rm -f "$tmp" "$tmp.raw"
}

parte_A() {
  echo "=================== A) Tabla de llamadas reales por el gateway ($GW) ==================="
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  local TL TE TA JL JE JA
  TL=$(token cliente-lectura "$S_LEC");      JL=$(claim "$TL" jti)
  TE=$(token cliente-exportador "$S_EXP");   JE=$(claim "$TE" jti)
  TA=$(token cliente-admin "$S_ADM");        JA=$(claim "$TA" jti)
  echo "tokens emitidos: lectura jti=$JL | exportador jti=$JE | admin jti=$JA"

  llamada 1  "sin token -> 401 + WWW-Authenticate"            -  -  -- "$GW/v2/search?q=test"
  llamada 2  "token basura -> 401"                            -  -  -- -H "Authorization: Bearer abc.def.ghi" "$GW/v2/search?q=test"
  llamada 3  "cliente-lectura, search:read -> 200"            cliente-lectura "$JL" -- -H "Authorization: Bearer $TL" "$GW/v2/search?q=test"
  llamada 4  "cliente-lectura, audit:read -> 200"             cliente-lectura "$JL" -- -H "Authorization: Bearer $TL" "$GW/v2/audit"
  llamada 5  "cliente-lectura GET /v2/exports sin export:read -> 403" cliente-lectura "$JL" -- -H "Authorization: Bearer $TL" "$GW/v2/exports"
  llamada 6  "cliente-exportador en /v2/search sin search:read -> 403" cliente-exportador "$JE" -- -H "Authorization: Bearer $TE" "$GW/v2/search?q=test"
  llamada 7  "cliente-exportador GET /v2/exports con export:read -> pasa la validación (el servicio responde 405, solo acepta POST)" cliente-exportador "$JE" -- -H "Authorization: Bearer $TE" "$GW/v2/exports"
  llamada 8  "cliente-admin, search:read -> 200"              cliente-admin "$JA" -- -H "Authorization: Bearer $TA" "$GW/v2/search?q=test"
  llamada 9  "cliente-lectura intenta revocar sin auth:revoke -> 403" cliente-lectura "$JL" -- -X POST -H "Authorization: Bearer $TL" -H 'content-type: application/json' -d "{\"jti\":\"$JL\"}" "$GW/v2/auth/revoke"
  llamada 10 "cliente-admin revoca el jti del cliente-lectura -> 200" cliente-admin "$JA" -- -X POST -H "Authorization: Bearer $TA" -H 'content-type: application/json' -d "{\"jti\":\"$JL\"}" "$GW/v2/auth/revoke"
  llamada 11 "token revocado (jti=$JL) reutilizado -> 401"    cliente-lectura "$JL" -- -H "Authorization: Bearer $TL" "$GW/v2/search?q=test"
  # token alg:none con el payload de lectura
  local H P NONE
  H=$(printf '{"alg":"none","typ":"JWT"}' | base64 | tr -d '=\n' | tr '+/' '-_')
  P=$(echo "$TA" | cut -d. -f2)
  NONE="$H.$P."
  llamada 12 "token alg:none -> 401"                          cliente-admin "$JA" -- -H "Authorization: Bearer $NONE" "$GW/v2/search?q=test"

  echo
  echo "--- auth-svc: logs JSON con client_id y jti (nunca el token completo) ---"
  docker logs --tail 12 "$CONT" 2>&1
  echo
  echo "--- métricas de auth-svc ---"
  curl -s "$AUTH/metrics" | grep -E '^auth_(requests|tokens_issued)_total'
}

parte_B() {
  echo "=================== B) p95 de /v2/search con y sin validación (100 solicitudes c/u) ==================="
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  local TA; TA=$(token cliente-admin "$S_ADM")
  echo "CON validación: HTTPS por el gateway + auth_request + token válido"
  medir "con validación " "$GW/v2/search?q=test" -H "Authorization: Bearer $TA"
  echo "SIN validación: search-svc directo (HTTP, puerto $DIRECT), sin gateway ni token"
  medir "sin validación " "$DIRECT/v2/search?q=test"
}

parte_C() {
  echo "=================== C) auth-svc detenido 60 s durante un bucle de solicitudes ==================="
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  local TL log T_STOP T_START
  TL=$(token cliente-lectura "$S_LEC")
  log=$(mktemp)
  ( for i in $(seq 1 340); do
      t=$(date +%s.%N)
      c=$(curl -sk "${RES[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TL" "$GW/v2/search?q=test")
      m=$(curl -sk "${RES[@]}" -o /dev/null -w '%{http_code}' "https://$HOST/api/")   # monolito: sin auth_request
      echo "$t $c $m" >> "$log"; sleep 0.25
    done ) &
  local LOOP=$!
  sleep 10
  docker stop -t 1 "$CONT" >/dev/null; T_STOP=$(date +%s.%N)
  echo "[$(date +%T)] auth-svc DETENIDO (docker stop $CONT)"
  sleep 60
  docker start "$CONT" >/dev/null; T_START=$(date +%s.%N)
  echo "[$(date +%T)] auth-svc ARRANCADO (docker start $CONT)"
  wait "$LOOP"
  echo
  echo "--- resultado del bucle (col 1: ruta protegida /v2/search; col 2: monolito /api/) ---"
  echo "durante la caída (STOP -> START):"
  awk -v a="$T_STOP" -v b="$T_START" '$1>=a && $1<b {n[$2]++; m[$3]++; t++}
      END{printf "  solicitudes=%d\n", t; for(k in n) printf "  /v2/search -> HTTP %s: %d\n", k, n[k]; for(k in m) printf "  monolito   -> HTTP %s: %d\n", k, m[k]}' "$log"
  awk -v a="$T_STOP" -v b="$T_START" '$1>=a && $1<b && $2==200 {x++} END{print "  *** 200 sin autenticar durante la caída: " (x+0) " (debe ser 0) ***"}' "$log"
  awk -v b="$T_START" '$1>=b && $2==200 {printf "  recuperación: primer 200 a los %.2f s de arrancar auth-svc\n", $1-b; exit}' "$log"
  echo
  echo "línea de tiempo de /v2/search (segundos desde el stop, código):"
  awk -v a="$T_STOP" '$1>=a-3 {printf "%.1f:%s ", $1-a, $2} END{print ""}' "$log" | fold -w 110
  rm -f "$log"
}

case "${1:-ALL}" in
  A) parte_A ;; B) parte_B ;; C) parte_C ;;
  ALL) parte_A; parte_B; parte_C ;;
  *) echo "uso: $0 [A|B|C]"; exit 1 ;;
esac
