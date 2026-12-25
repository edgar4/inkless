GO ?= go
TOOL := $(GO) tool -modfile=tools/go.mod
GOLANGCI_LINT := $(TOOL) golangci-lint
GOVULNCHECK := $(TOOL) govulncheck
TRIVY := docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v $(CURDIR)/tmp/trivy:/root/.cache -e TMPDIR=/root/.cache/tmp aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
IMAGE ?= inkless:dev
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -buildid= -X main.version=$(VERSION)
COVER_MIN := 74
COVER_FLAGS := -coverpkg=./... -coverprofile=coverage.out
COVER_CHECK = $(GO) tool cover -func=coverage.out | awk '/^total:/ {sub("%", "", $$3); printf "coverage %.1f%% (minimum $(COVER_MIN)%%)\n", $$3; if ($$3 + 0 < $(COVER_MIN)) exit 1}'
DB_UP ?= docker compose --profile test up -d --wait postgres mysql minio openbao mailpit
TEST_POSTGRES_URL ?= postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable
TEST_MYSQL_URL ?= mysql://root@127.0.0.1:13306/
TEST_S3_URL ?= s3://inkless-test?region=us-east-1&endpoint=http://127.0.0.1:19000&path_style=true
TEST_TRANSIT_URL ?= transit+http://127.0.0.1:18200/transit/inkless-test
MAILPIT_PORT ?= 8025
MAILPIT_SMTP_PORT ?= 1025
export MAILPIT_PORT MAILPIT_SMTP_PORT

.DEFAULT_GOAL := help
.PHONY: help build fmt fmt-check lint test test-race test-db e2e cover vuln tidy-check fixtures run docker-build docker-run docker-scan dss ci

help: ## List targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-13s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build bin/inkless
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/inkless ./cmd/inkless

fmt: ## Format code (gofumpt, goimports)
	$(GOLANGCI_LINT) fmt

fmt-check: ## Fail if gofumpt or goimports would change any file
	$(GOLANGCI_LINT) fmt --diff

lint: ## Run golangci-lint with .golangci.yml
	$(GOLANGCI_LINT) run

test: ## Run unit and acceptance tests on SQLite
	$(GO) test ./...

test-race: ## Run tests with the race detector on SQLite
	$(GO) test -race ./...

test-db: ## Run tests on SQLite, PostgreSQL, MySQL, MinIO, OpenBao and Mailpit with race detector and coverage check (starts them with docker compose)
	$(DB_UP)
	INKLESS_TEST_POSTGRES_URL='$(TEST_POSTGRES_URL)' INKLESS_TEST_MYSQL_URL='$(TEST_MYSQL_URL)' INKLESS_TEST_S3_URL='$(TEST_S3_URL)' INKLESS_TEST_TRANSIT_URL='$(TEST_TRANSIT_URL)' INKLESS_TEST_SIGNING_KEY='$(TEST_TRANSIT_URL)' VAULT_TOKEN=inkless-dev-token INKLESS_TEST_SMTP_URL=smtp://127.0.0.1:$(MAILPIT_SMTP_PORT) INKLESS_TEST_MAILPIT_URL=http://127.0.0.1:$(MAILPIT_PORT) AWS_ACCESS_KEY_ID=inkless-dev AWS_SECRET_ACCESS_KEY=inkless-dev-secret $(GO) test -race $(COVER_FLAGS) ./...
	@$(COVER_CHECK)

e2e: ## Run the end-to-end example
	$(GO) run ./examples/e2e

cover: ## Run tests with coverage and fail below COVER_MIN percent
	$(GO) test $(COVER_FLAGS) ./...
	@$(COVER_CHECK)

vuln: ## Check dependencies for known vulnerabilities
	$(GOVULNCHECK) ./...

tidy-check: ## Fail if go mod tidy would change go.mod/go.sum or tools/go.mod
	$(GO) mod tidy -diff
	cd tools && $(GO) mod tidy -diff

fixtures: ## Write a fresh signed sample and the files that verify it to tmp/fixture
	$(GO) run ./examples/e2e -out tmp/fixture

run: ## Run inkless dev
	$(GO) run ./cmd/inkless dev

docker-build: ## Build the container image as $(IMAGE)
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

docker-run: ## Run the image with docker compose (development mode, SQLite)
	docker compose up --build

docker-scan: docker-build ## Fail on HIGH or CRITICAL vulnerabilities in the image
	mkdir -p tmp/trivy/tmp
	$(TRIVY) image --exit-code 1 --severity HIGH,CRITICAL --no-progress $(IMAGE)

dss: ## Validate seals with the EU DSS webapp in Docker (slow; builds DSS on first run)
	GO="$(GO)" scripts/dss.sh

ci: tidy-check fmt-check lint test-race cover vuln build docker-scan ## Run every check CI runs except test-db
