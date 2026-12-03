# Examen Primer Final (variante C). Los objetivos que exige la guía son examen-test y examen-e2e.
SHELL := /bin/bash

E2E_GATEWAY_PORT ?= 4443
E2E_AUTH_PORT   ?= 4105
RESULTADOS := examen/resultados
CERTS      := examen/.certs
COMPOSE_E2E := docker compose -p examen-e2e -f examen/compose.e2e.yml
AUTH_DIR   := cna/services/auth-svc

.PHONY: examen-test examen-e2e examen-verificar examen-down deps certs

# Dependencias de auth-svc (bcryptjs). Con package-lock.json usa npm ci; sin él, npm install.
deps:
	@test -d $(AUTH_DIR)/node_modules/bcryptjs || (cd $(AUTH_DIR) && (npm ci || npm install))

# Pruebas unitarias y de contrato: no necesitan red ni Docker.
examen-test: deps
	@mkdir -p $(RESULTADOS)
	node --test --test-reporter=spec --test-reporter-destination=stdout \
	  --test-reporter=junit --test-reporter-destination=$(RESULTADOS)/junit-unit.xml \
	  $(AUTH_DIR)/test/*.test.js examen/pruebas/unit/*.test.js

# Certificado autofirmado solo para las pruebas (no se versiona).
certs:
	@mkdir -p $(CERTS)
	@test -f $(CERTS)/localhost.crt || openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
	  -keyout $(CERTS)/localhost.key -out $(CERTS)/localhost.crt -subj "/CN=localhost" \
	  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
	@chmod 644 $(CERTS)/localhost.key

# Levanta gateway + auth-svc + stub con docker compose, corre T1-T4 (+R5) y siempre baja el entorno.
# Termina con código 0 solo si todas las pruebas pasan.
examen-e2e: certs
	@mkdir -p $(RESULTADOS)
	E2E_GATEWAY_PORT=$(E2E_GATEWAY_PORT) E2E_AUTH_PORT=$(E2E_AUTH_PORT) $(COMPOSE_E2E) up -d --build --wait; \
	status=$$?; \
	if [ $$status -eq 0 ]; then \
	  E2E_BASE_URL=https://127.0.0.1:$(E2E_GATEWAY_PORT) E2E_AUTH_URL=http://127.0.0.1:$(E2E_AUTH_PORT) \
	  NODE_EXTRA_CA_CERTS=$(CURDIR)/$(CERTS)/localhost.crt \
	  node --test --test-reporter=spec --test-reporter-destination=stdout \
	    --test-reporter=junit --test-reporter-destination=$(RESULTADOS)/junit-e2e.xml \
	    examen/pruebas/e2e/*.test.js; \
	  status=$$?; \
	fi; \
	$(COMPOSE_E2E) logs --no-color > $(RESULTADOS)/compose-logs.txt 2>&1; \
	$(COMPOSE_E2E) down -v --remove-orphans; \
	exit $$status

# Une los reportes JUnit y escribe examen/resultados/verificacion.json (un objeto por requisito).
examen-verificar:
	@bash examen/verificar.sh

examen-down:
	-$(COMPOSE_E2E) down -v --remove-orphans
