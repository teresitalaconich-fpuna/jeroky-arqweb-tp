# ADR-011: Dónde se valida el token

- **Estado:** aceptada
- **Fecha:** 02/12/2026
- **Contexto del examen:** Primer Final, variante C (autenticación y autorización del API con JWT)

## Contexto

En el TP II cualquiera que llegue al gateway puede llamar a `/v2/*`. Hay que exigir un token en
todas las rutas salvo `POST /v2/auth/token`, autorizar por scope (`search:read`, `audit:read`,
`export:write`, `export:read`), poder revocar un token en 5 s como máximo y, si el servicio de
identidad (`auth-svc`) falla, **no dejar pasar nada** sin autenticar, sin afectar al monolito.

La pregunta de diseño es dónde se valida el token: en el gateway o en cada servicio.

## Decisión

**El gateway Nginx valida cada petición a `/v2/*` con `auth_request`**, preguntándole a `auth-svc`
en `GET /internal/validate`. El gateway le reenvía la cabecera `Authorization`, el método y la URI
originales (`X-Original-Method`, `X-Original-URI`). `auth-svc` verifica la firma HS256 (solo acepta
`alg=HS256`), la expiración y la lista de revocados, y decide el scope con una única tabla
(`policy.js`). Responde 204 (pasa), 401 o 403.

- Los 401 y 403 se traducen en el gateway a JSON uniforme (`@unauthorized` / `@forbidden`) con
  `WWW-Authenticate: Bearer`. El motivo exacto del 401 (vencido, firma, `alg: none`, revocado) solo
  queda en el log de `auth-svc`, no en la respuesta.
- Si `auth-svc` no responde, `auth_request` falla con 500 y el gateway lo traduce a **503 JSON**
  (*fail closed*). `/api/` (monolito) y `/` (frontend) no usan `auth_request` y siguen en 200.
- **Sin caché de validación.** El enunciado permite como máximo 30 s; se eligió 0 s porque la
  revocación debe valer en 5 s y una caché de, por ejemplo, 30 s lo rompería. Con 0 s la revocación
  es inmediata (se mide en la prueba T4 y en la evidencia E1).
- Los scopes no se declaran en cada `location` de Nginx sino en `policy.js`; el contrato OpenAPI se
  verifica contra esa misma función en las pruebas de contrato, para que no diverjan.
- Todo lo no catalogado se trata con cuidado: una URI ambigua (`%`, `//`, `..`) se **deniega** y
  una ruta desconocida de `/v2/` exige token (con token válido responde 404).

## Alternativas descartadas

1. **Validar el JWT en cada servicio** (search, audit, export) con una librería común.
   Evita el salto extra y que el gateway dependa de `auth-svc` en tiempo de petición, pero obliga a
   modificar los tres servicios, repite la lógica (y sus errores) en cada uno, deja a un servicio
   nuevo sin protección si olvida añadirla, y la revocación exigiría que cada servicio consultara
   la lista de revocados de todos modos. Se descartó por duplicar la política y ampliar la superficie
   de cambio.
2. **Validar la firma en el propio Nginx sin llamar a `auth-svc`** (por ejemplo con njs y una clave
   pública RS256/JWKS). Quita la dependencia en tiempo de petición, pero requiere un módulo que la
   imagen `nginx:stable-alpine` no trae, y la revocación en 5 s volvería a exigir consultar a
   `auth-svc` o distribuir la lista. Se descartó por complejidad y por no cumplir la revocación.

## Consecuencias

Positivas:
- Un único punto de control y de política; los servicios de negocio no cambian.
- Revocación inmediata y trazabilidad central (log JSON con `client_id` y `jti` por decisión).

Negativas (asumidas):
- **Latencia:** cada petición a `/v2/*` hace un salto HTTP extra a `auth-svc`. El costo se mide en
  la evidencia E1 (p95 de `/v2/search` con y sin validación, 100 peticiones cada una).
- **Disponibilidad:** `auth-svc` pasa a ser punto único de falla para `/v2/*`: si cae, el API
  responde 503 (decisión deliberada de *fail closed* antes que abrir el acceso).
- **Acoplamiento:** el gateway conoce a `auth-svc` y su contrato interno (`/internal/validate`).
- **Efecto colateral de `error_page 500`:** para detectar a `auth-svc` caído se traduce el 500 a 503
  en `/v2/*`; por eso un 500 real de un servicio de negocio también sale como 503 JSON allí.
- **Clave compartida (HS256):** quien pueda verificar tokens también podría firmarlos; por eso solo
  `auth-svc` conoce la clave. Rotarla invalida todos los tokens vigentes.
- **Estado en una sola instancia:** la lista de revocados vive en memoria y se persiste en un archivo
  del volumen `/data`; escalar `auth-svc` a varias réplicas exigiría un almacén compartido.
- Los puertos de los servicios (3102–3105) siguen publicados en `127.0.0.1` de la VM: quien ya esté
  en la máquina puede saltarse el gateway. Fuera de alcance de este examen.
