# AETHERION developer tasks. Run `make help` for the list.
SHELL := /bin/bash
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X github.com/aetherion/aetherion/internal/api.Version=$(VERSION)
BIN := bin
TEST_DB ?= postgres://postgres:postgres@localhost:5432/aether_test?sslmode=disable

.DEFAULT_GOAL := help
.PHONY: help build web test test-e2e lint vet fmt archlint eventcompat disclosure catalog catalog-docs sdk check dev dev-web compose-up compose-down compose-smoke clean

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n",$$1,$$2}'

build: ## Build aetherd, aeth-worker, aeth and catalogctl into ./bin
	@mkdir -p $(BIN)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/aetherd ./cmd/aetherd
	go build -trimpath -ldflags "-s -w" -o $(BIN)/aeth-worker ./cmd/aeth-worker
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN)/aeth ./cmd/aeth
	go build -trimpath -o $(BIN)/catalogctl ./cmd/catalogctl

web: ## Build the web console into web/dist
	cd web && npm ci --no-audit --no-fund && npm run build

test: ## Unit tests (Go + web)
	go test ./...
	cd web && npm test

test-e2e: ## End-to-end tests against a disposable PostgreSQL (TEST_DB is wiped)
	AETHER_TEST_DATABASE_URL="$(TEST_DB)" go test -count=1 -race ./...

vet: ## go vet
	go vet ./...

fmt: ## Check gofmt
	@out=$$(gofmt -l $$(git ls-files '*.go')); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

archlint: ## Enforce module boundaries
	go run ./tools/archlint

disclosure: ## Regenerate docs/TEST_DISCLOSURE.md (real vs simulated vs syntactic tests)
	go run ./tools/testdisclosure

eventcompat: ## Event schemas stay compatible with BASE_REF
	go run ./tools/eventcompat $(BASE_REF)

BASE_REF ?= origin/main
catalog: ## Validate the capability catalog; fails if any capability was deleted vs BASE_REF
	@mkdir -p $(BIN)
	@if git cat-file -e $(BASE_REF):catalog/capabilities.yaml 2>/dev/null; then \
	  git show $(BASE_REF):catalog/capabilities.yaml > $(BIN)/catalog-base.yaml; \
	  go run ./cmd/catalogctl validate -base $(BIN)/catalog-base.yaml; \
	else go run ./cmd/catalogctl validate; fi

catalog-docs: ## Regenerate docs/CAPABILITY_CATALOG.md and docs/TRACEABILITY.md
	go run ./cmd/catalogctl generate

sdk: ## Regenerate the Go, TypeScript and Python SDKs from api/openapi.yaml
	go run ./tools/sdkgen

lint: fmt vet archlint catalog ## All static checks
	cd web && npm run typecheck

check: lint test ## Everything CI runs, except e2e

dev: ## Run aetherd + worker against local PostgreSQL (see docs/guides/DEVELOPMENT.md)
	./scripts/dev.sh

dev-web: ## Vite dev server with API proxy to :8080
	cd web && npm run dev

compose-up: ## Start the full stack with Docker Compose
	docker compose -f deploy/compose/compose.yaml --env-file deploy/compose/.env up --build -d

compose-smoke: ## Build images and smoke-test the Compose stack end to end (fresh secrets, cleaned up after)
	scripts/compose-smoke.sh

compose-down: ## Stop the Compose stack
	docker compose -f deploy/compose/compose.yaml --env-file deploy/compose/.env down

clean: ## Remove build output
	rm -rf $(BIN) web/dist
