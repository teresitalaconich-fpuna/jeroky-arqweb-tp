# Examen Primer Final — Variante C (Autenticación y autorización del API con JWT)

- **Estudiante:** Teresita Jazmín Laconich López (`teresitalaconich-fpuna`)
- **Materia / examen:** Arquitectura WEB — Primer Final (docente: Rodrigo Benítez)
- **Variante:** C
- **Equipo de origen:** equipo del TP II de Hilda Almeida (repositorio del TP II: `marilenebntz/jeroky-arqweb-tp`, rama `tp2-cloud-native`)
- **Commit base:** `981b76b24d637add3513b91db48ea84f518baef0` (último commit del TP II antes de T0)
- **Rama de entrega:** `Primer-Final-CNA` · **Etiqueta:** `examen-final`

## Qué se agregó

| Pieza | Dónde |
|---|---|
| Servicio de identidad `auth-svc` (client credentials, JWT HS256, revocación, métricas, logs) | `cna/services/auth-svc/` |
| Gateway con `auth_request` y errores JSON uniformes (contenedor) | `cna/deploy/gateway/nginx.conf` |
| Gateway de la VM (`https://arqui.local`) | `cna/deploy/vm/arqui.nginx.conf` |
| Servicio `auth` en el compose del TP II y límites en la VM | `cna/infra/aislado/compose.yml`, `cna/deploy/vm/compose.vm.yml` |
| ADR-011, contratos, diagrama | `examen/adr/`, `examen/contratos/`, `examen/diagramas/` |
| Pruebas T1–T4 (e2e), unitarias y de contrato | `examen/pruebas/`, `cna/services/auth-svc/test/` |
| Stub del monolito y de los servicios para el CI | `examen/stubs/upstream-stub.js`, `examen/compose.e2e.yml` |
| CI | `.github/workflows/examen.yml`, `Makefile`, `examen/verificar.sh` |

## Cómo ejecutar

```bash
make examen-test     # unitarias + contrato (necesita Node 22; instala bcryptjs la primera vez)
make examen-e2e      # docker compose: gateway real + auth-svc real + stub; corre T1–T4 y R5
make examen-verificar  # escribe examen/resultados/verificacion.json (R1–R5)
```

En la VM del TP II, además: `cna/infra/aislado` con el compose del TP (incluye el servicio `auth`),
y el gateway de la VM con `cna/deploy/vm/arqui.nginx.conf`.

Clientes de prueba (`cna/services/auth-svc/clients.json`; los secretos llegan por variables de
entorno y en `auth-svc` solo se conserva su hash bcrypt):

| client_id | scopes |
|---|---|
| `cliente-lectura` | `search:read`, `audit:read` |
| `cliente-exportador` | `export:write`, `export:read` |
| `cliente-admin` | los cuatro anteriores + `auth:revoke` |

## Requisitos → dónde se cumplen y cómo se prueban

| Req. | Qué | Prueba |
|---|---|---|
| R1 | `POST /v2/auth/token` (client credentials, secretos con bcrypt, JWT de 15 min con `sub`, `scope`, `iat`, `exp`, `jti`) | T1, pruebas unitarias del servidor |
| R2 | Todas las rutas `/v2/*` salvo el token exigen token; 401 JSON uniforme con `WWW-Authenticate: Bearer` | T1, T2 |
| R3 | `auth-svc` caído → 503 JSON, nunca 200; el monolito sigue en 200; sin caché (ADR-011) | T3 |
| R4 | Scopes → 403 JSON; tres clientes distintos; `POST /v2/auth/revoke` rechaza el token en ≤ 5 s | T4 |
| R5 | `auth_requests_total{result}`, `auth_tokens_issued_total`; logs JSON con `client_id` y `jti`, sin token | T5 (e2e) y pruebas unitarias |

## Decisiones tomadas

- Validación en el gateway con `auth_request` (ver `adr/ADR-011-validacion-de-token-en-el-gateway.md`).
- Sin caché de validación: la revocación vale de inmediato.
- Revocar exige el scope `auth:revoke` (solo `cliente-admin`) y `auth-svc` lo comprueba por sí mismo.
- Política de scopes en un solo lugar (`policy.js`); el contrato OpenAPI se verifica contra ella.
- JWT implementado con `crypto` de Node (solo HS256; `alg: none` y cualquier otro algoritmo se rechazan).
- Para el CI el monolito y los servicios de negocio son un stub; el gateway y `auth-svc` son los reales.

## Limitaciones conocidas

- `auth-svc` es una sola instancia; la lista de revocados está en memoria y en un archivo del volumen.
- Clave de firma compartida (HS256): rotarla invalida todos los tokens vigentes.
- En `/v2/*` un 500 real de un servicio de negocio también sale como 503 JSON (efecto de `error_page 500`).
- Los secretos de laboratorio por defecto del compose (`lab-*-cambiar`) deben sustituirse en `.env.local`.
- Los puertos de los servicios siguen publicados en `127.0.0.1` de la VM (se puede saltar el gateway desde la propia máquina).
- El p95 «sin validación» se midió contra `search-svc` directo (HTTP, sin gateway ni TLS); por eso la diferencia con el caso «con validación» es una cota superior del costo del token, no solo de la validación.
- La tabla de la evidencia E1 no incluye la fila 503: esa respuesta se muestra en la prueba de caída (parte C).

## Estado de R1–R5

| Req. | Estado | Evidencia |
|---|---|---|
| R1 | Cumplido | T1, pruebas unitarias, E1 (llamadas 3, 4, 8) |
| R2 | Cumplido | T1, T2, E1 (llamadas 1, 2, 12) |
| R3 | Cumplido | T3, E1 parte C |
| R4 | Cumplido | T4, E1 (llamadas 5, 6, 9, 10, 11) |
| R5 | Cumplido | T5, E1 (logs y métricas de la parte A) |

**CI:** el workflow `examen` termina en verde (`make examen-test` y `make examen-e2e`) y publica el artefacto `resultados-examen`.

## Evidencia E1 (VM `jeroky-arqweb-vm`, `https://arqui.local`)

El script `evidencias/EX-C-E1-medir.sh` genera las tres partes; su salida completa está en `evidencias/EX-C-E1-salida-A.txt`, `-B.txt` y `-C.txt`.

**A. Llamadas reales por el gateway (12 `curl -i`, captura `EX-C-E1-tabla.png`).** Incluye 200, 401 (sin token, token basura, `alg: none`, token revocado) y 403 (scope insuficiente, revocar sin `auth:revoke`). Cada llamada muestra `client_id` y `jti`; los logs JSON de `auth-svc` los registran sin el token completo, y las métricas cuentan cada resultado.

**B. Latencia de `/v2/search` (100 solicitudes cada una, captura `EX-C-E1-p95.png`).**

| Caso | p50 | p95 | máx. |
|---|---|---|---|
| Con validación (HTTPS por el gateway + `auth_request`) | 9,6 ms | 12,5 ms | 15,0 ms |
| Sin validación (`search-svc` directo, HTTP) | 2,1 ms | 2,7 ms | 3,5 ms |

Costo observado en el p95: unos 10 ms. Las solicitudes se espaciaron 250 ms por el límite de 5 r/s por IP del gateway.

**C. `auth-svc` detenido 60 s (captura `EX-C-E1-caida.png`).** Con el servicio detenido, las 216 solicitudes a `/v2/search` devolvieron 503, ninguna devolvió 200 sin autenticar y el monolito (`/api/`) devolvió 200 en las 216. Al arrancar `auth-svc`, el primer 200 volvió a los 1,24 s.
