GO ?= go
GOLANGCI_LINT := $(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
GOVULNCHECK := $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.9.0
COVER_MIN := 0
TEST_POSTGRES_URL ?= postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable
TEST_MYSQL_URL ?= mysql://root@127.0.0.1:13306/

.DEFAULT_GOAL := help
.PHONY: help build fmt vet lint test test-race test-db e2e cover vuln tidy-check fixtures run ci

help: ## List targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-11s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build bin/inkless
	$(GO) build -trimpath -o bin/inkless ./cmd/inkless

fmt: ## Format code (gofumpt, goimports)
	$(GOLANGCI_LINT) fmt

vet: ## Run go vet
	$(GO) vet ./...

lint: ## Run golangci-lint with .golangci.yml
	$(GOLANGCI_LINT) run

test: ## Run unit and acceptance tests on SQLite
	$(GO) test ./...

test-race: ## Run tests with the race detector on SQLite
	$(GO) test -race ./...

test-db: ## Run tests on SQLite, PostgreSQL and MySQL (starts them with docker compose)
	docker compose --profile test up -d --wait postgres mysql
	INKLESS_TEST_POSTGRES_URL='$(TEST_POSTGRES_URL)' INKLESS_TEST_MYSQL_URL='$(TEST_MYSQL_URL)' $(GO) test -race ./...

e2e: ## Run the end-to-end example
	$(GO) run ./examples/e2e

cover: ## Run tests with coverage and fail below COVER_MIN percent
	$(GO) test -coverpkg=./... -coverprofile=coverage.out ./...
	@$(GO) tool cover -func=coverage.out | awk '/^total:/ {sub("%", "", $$3); printf "coverage %.1f%% (minimum $(COVER_MIN)%%)\n", $$3; if ($$3 + 0 < $(COVER_MIN)) exit 1}'

vuln: ## Check dependencies for known vulnerabilities
	$(GOVULNCHECK) ./...

tidy-check: ## Fail if go mod tidy would change go.mod or go.sum
	$(GO) mod tidy -diff

fixtures: ## Write a fresh synthetic fixture to tmp/fixture
	$(GO) run ./cmd/inkless-fixture -out tmp/fixture

run: ## Run inkless serve in development mode
	$(GO) run ./cmd/inkless serve

ci: tidy-check vet lint test-race cover vuln build ## Run every check CI runs except test-db
