# AbuseSuite v2 operations. `make help` lists targets.
SHELL := /bin/sh
DC := docker compose
EDGE_MODE ?= $(or $(shell sed -n 's/^EDGE_MODE=//p' .env 2>/dev/null | tail -1),https)
HOST ?= $(shell sed -n 's#^PUBLIC_BASE_URL=https\?://\([^/:]*\).*#\1#p' .env 2>/dev/null)

.PHONY: help secrets certs up down build pull ps logs migrate recompute backfill-mitre backup restore import-rules smoke test lint mail-test check hooks

help:            ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

secrets:         ## Print fresh random values for SECRET_KEY / REDIS_PASSWORD
	@echo "SECRET_KEY=$$(openssl rand -hex 32)"; echo "REDIS_PASSWORD=$$(openssl rand -hex 24)"

certs:           ## Self-signed cert for $(HOST) (replace with the company CA cert if available)
	@test -n "$(HOST)" || { echo "set PUBLIC_BASE_URL in .env or pass HOST=..."; exit 1; }
	mkdir -p infra/nginx/certs
	openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
	  -keyout infra/nginx/certs/tls.key -out infra/nginx/certs/tls.crt \
	  -subj "/CN=$(HOST)" -addext "subjectAltName=DNS:$(HOST)"
	chmod 644 infra/nginx/certs/tls.crt infra/nginx/certs/tls.key  # nginx runs as uid 101; keep the checkout itself private (chmod 700 ~)

build:           ## Build images
	$(DC) build

up:              ## Start / update the stack
	@[ "$(EDGE_MODE)" = http ] || test -f infra/nginx/certs/tls.crt || { echo "no TLS cert: run 'make certs', copy tls.crt/tls.key into infra/nginx/certs, or set EDGE_MODE=http"; exit 1; }
	@mkdir -p infra/nginx/certs
	$(DC) up -d --build --remove-orphans
	$(DC) ps

down:            ## Stop the stack (volumes are kept)
	$(DC) down

ps:              ## Service status
	$(DC) ps

logs:            ## Follow logs (S=service)
	$(DC) logs -f --tail=200 $(S)

migrate:         ## Run schema bootstrap/migrations
	$(DC) run --rm api python -m app.db_bootstrap

recompute:       ## Re-resolve vendor/product for every CVE (after upgrade)
	$(DC) exec api python -c "from app.tasks.cve_tasks import recompute_identity as t; print(t.delay().id)"
backfill-mitre:  ## Add MITRE/CNA vendor-product evidence to stored CVEs (downloads ~600 MB)
	$(DC) exec api python -c "from app.tasks.cve_tasks import backfill_identity_from_mitre as t; print(t.delay().id)"

backup:          ## Take a database backup now
	$(DC) exec pg-backup /backup.sh now

restore:         ## Restore FILE=backups/<name>.dump (destructive)
	@test -n "$(FILE)" || { echo "usage: make restore FILE=backups/abusesuite-....dump"; exit 1; }
	$(DC) stop api worker beat
	$(DC) exec pg-backup /restore.sh /backups/$(notdir $(FILE))
	$(DC) start api worker beat

import-rules:    ## Copy an existing rules YAML into the rules volume: FILE=path
	@test -f "$(FILE)" || { echo "usage: make import-rules FILE=path/to/abusecve_filters.yaml"; exit 1; }
	$(DC) exec -T api sh -c 'cat > /rules/.import.tmp && mv /rules/.import.tmp /rules/abusecve_filters.yaml' < "$(FILE)"
	@echo "imported; workers pick it up on the next scan (mtime reload)"

mail-test:       ## Send the mail canary now
	$(DC) exec worker celery -A app.tasks.celery_app call app.tasks.health_tasks.mail_canary

smoke:           ## End-to-end checks against the running stack
	./scripts/smoke.sh "$(HOST)"

check:           ## Run every check CI runs (lint, tests, build, configs)
	./scripts/check.sh

hooks:           ## Run `make check` automatically before every git push
	git config core.hooksPath .githooks

test:            ## Backend tests
	cd services/api && .venv/bin/python -m pytest -q

lint:            ## Backend lint
	cd services/api && .venv/bin/ruff check app tests
