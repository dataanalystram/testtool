# Axiom developer entry points. Requires Docker (Compose v2), the Rust toolchain from
# rust-toolchain.toml and cargo-nextest 0.9.155. CI runs the same commands (.github/workflows).
#
#   make dev              PostgreSQL 18 + Keycloak 26.8.4 on 127.0.0.1
#   make dev-aws|dev-gcp|dev-azure   core + that cloud's emulator(s)
#   make test             every Rust test against the local stack (Stage A equivalent)
#   make test-security    tenancy, identity and audit attack suites only
#   make test-cloud       shared cloud contract suite: local adapters + Floci AWS
#   make test-portability same contract suite across every adapter available locally
#   make test-byoc        static BYOC checks (tofu fmt/validate, checkov); no cloud is touched
#   make test-recovery    outbox / idempotency recovery suite
#   make demo-e2e         section 18 end-to-end business demonstration (PostgreSQL 18 + Keycloak)
#   make clean-test-environment   stop containers, delete volumes and leftover test databases

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

COMPOSE_DIR := deployment/compose
ENV_FILE    := $(COMPOSE_DIR)/.env
COMPOSE     := docker compose --project-directory $(COMPOSE_DIR) -f $(COMPOSE_DIR)/compose.yaml --env-file $(ENV_FILE)
NEXTEST     := cargo nextest run --workspace --locked
PG_URL       = postgres://postgres:$$(grep '^AXIOM_PG_ADMIN_PASSWORD=' $(ENV_FILE) | cut -d= -f2)@127.0.0.1:5432/postgres

.PHONY: help env dev dev-aws dev-gcp dev-azure wait-core wait-aws test test-security test-cloud \
        test-portability test-byoc test-recovery clean-test-environment
.PHONY: demo-e2e

help:
	@grep -E '^#   make' Makefile | sed 's/^#   //'

## Random local-only passwords, created once and git-ignored (.env is in .gitignore).
env:
	@if [ ! -f $(ENV_FILE) ]; then \
	  umask 077; \
	  { echo "AXIOM_PG_ADMIN_PASSWORD=$$(openssl rand -hex 24)"; \
	    echo "AXIOM_KC_ADMIN_PASSWORD=$$(openssl rand -hex 24)"; } > $(ENV_FILE); \
	  echo "created $(ENV_FILE) (local only, git-ignored)"; \
	fi

dev: env
	$(COMPOSE) up -d --wait --wait-timeout 300 postgres keycloak

dev-aws: env
	$(COMPOSE) --profile aws up -d --wait --wait-timeout 300
	@$(MAKE) --no-print-directory wait-aws

dev-gcp: env
	$(COMPOSE) --profile gcp up -d --wait --wait-timeout 300

dev-azure: env
	$(COMPOSE) --profile azure up -d --wait --wait-timeout 300

wait-aws:
	@for i in $$(seq 1 90); do \
	  curl -fsS http://127.0.0.1:4566/_floci/health >/dev/null 2>&1 && { echo "floci-aws ready"; exit 0; }; \
	  curl -fsS http://127.0.0.1:4566/_localstack/health >/dev/null 2>&1 && { echo "floci-aws ready"; exit 0; }; \
	  sleep 2; \
	done; echo "floci-aws not ready"; exit 1

test: dev
	AXIOM_TEST_ADMIN_URL="$(PG_URL)" AXIOM_TEST_KEYCLOAK_URL=http://127.0.0.1:8080 $(NEXTEST)

test-security: dev
	AXIOM_TEST_ADMIN_URL="$(PG_URL)" AXIOM_TEST_KEYCLOAK_URL=http://127.0.0.1:8080 \
	  $(NEXTEST) -E 'package(axiom-tenancy) | package(axiom-identity) | package(axiom-audit) | package(axiom-authorization)'

test-cloud: dev-aws
	AXIOM_TEST_AWS_ENDPOINT=http://127.0.0.1:4566 AXIOM_REQUIRE_EMULATORS=1 AWS_EC2_METADATA_DISABLED=true \
	  $(NEXTEST) -E 'package(axiom-cloud-local) | package(axiom-cloud-aws)'

# GCP and Azure adapters are not written yet; when they land they join this filter.
test-portability: test-cloud

test-byoc:
	tofu fmt -check -recursive infrastructure
	for d in infrastructure/tofu/*/; do (cd "$$d" && tofu init -backend=false -input=false >/dev/null && tofu validate); done
	checkov -d infrastructure --quiet --compact
	@echo "Static BYOC checks only. Real-cloud BYOC validation (Stage C/D) needs an approved account: docs/CLOUD_VALIDATION_RUNBOOK.md"

test-recovery: dev
	AXIOM_TEST_ADMIN_URL="$(PG_URL)" $(NEXTEST) -E 'package(axiom-recovery-tests)'

# Section 18 demonstration (docs/DEMO_E2E.md): one HTTP-level test on the local stack. CI runs the
# same test inside Stage A (cargo nextest --workspace).
demo-e2e: dev
	AXIOM_TEST_ADMIN_URL="$(PG_URL)" AXIOM_TEST_KEYCLOAK_URL=http://127.0.0.1:8080 \
	  AXIOM_TEST_KEYCLOAK_ADMIN_USER=axiom-local-admin \
	  AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD="$$(grep '^AXIOM_KC_ADMIN_PASSWORD=' $(ENV_FILE) | cut -d= -f2)" \
	  AXIOM_REQUIRE_INTEGRATION=1 cargo nextest run --locked -p axiom-api --test demo_e2e_18

clean-test-environment:
	-@if [ -f $(ENV_FILE) ] && $(COMPOSE) ps --status running postgres -q | grep -q .; then \
	  $(COMPOSE) exec -T postgres psql -U postgres -Atc \
	    "SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE);', datname) FROM pg_database WHERE datname LIKE 'axiom\_t\_%'" \
	  | $(COMPOSE) exec -T postgres psql -U postgres -q; \
	fi
	-$(COMPOSE) --profile aws --profile gcp --profile azure down -v --remove-orphans
	rm -rf evidence-out target/nextest
