# Uso de asistentes de IA

- **Herramienta:** Claude (Anthropic), en conversación de chat.
- **Para qué se usó:** diseño de la solución de la variante C y primera versión del código de
  `auth-svc`, de la configuración de Nginx, del compose, de las pruebas, del Makefile y del workflow
  de CI, y borradores de ADR-011, del diagrama y de este directorio de documentación.
- **Cómo se verificó lo generado:**
  - `make examen-test`: pruebas unitarias y de contrato de `auth-svc` (JWT, política de scopes,
    emisión, revocación, métricas, logs y contrato OpenAPI contra la política).
  - `make examen-e2e` y el workflow `examen.yml`: pruebas T1–T4 (y R5) contra el gateway Nginx real
    y `auth-svc` real, con un stub en lugar del monolito.
  - Ejecución en la VM del TP II y capturas con medición en `examen/evidencias/`.
  - Lectura y ajuste del código, de la configuración y de los documentos por la estudiante.
