# Examen Primer Final — Variante C (Autenticación y autorización del API con JWT)

- **Estudiante:** _[completar nombre completo]_
- **Materia / examen:** Arquitectura WEB — Primer Final (docente: Rodrigo Benítez)
- **Variante:** C
- **Equipo de origen:** _[completar]_ (repositorio del TP II: `marilenebntz/jeroky-arqweb-tp`, rama `tp2-cloud-native`)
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
- _[completar al final: estado de R1–R5, resultado del CI y qué quedó parcial]_
