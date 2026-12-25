.PHONY: all build build-web run dev dev-web run-local dev-local dev-web-local test lint clean help init-config

BINARY_NAME=faradaiwire
CONFIG_FILE ?=
PORT ?=
ADMIN_PORT ?=
WIRE_HOME ?=

LOCAL_HOME ?= $(CURDIR)/.faradaiwire-local
LOCAL_CONFIG ?= config.local.yaml
LOCAL_PORT ?= 29410
LOCAL_ADMIN_PORT ?= 29415
LOCAL_WEB_DEV_PORT ?= 29418

RUN_FLAGS = $(if $(CONFIG_FILE),--config "$(CONFIG_FILE)",) $(if $(PORT),--port $(PORT),) $(if $(ADMIN_PORT),--admin-port $(ADMIN_PORT),)
RUN_ENV = $(if $(WIRE_HOME),FARADAI_WIRE_HOME="$(WIRE_HOME)",)

help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-18s\033[0m %s\n", $$1, $$2}'

build-web: ## Build the React SPA frontend
	@if [ -d "web/node_modules" ] && command -v npm >/dev/null 2>&1; then \
		echo "==> Building React SPA in web/..."; \
		(cd web && npm run build); \
	elif [ -d "web/dist" ]; then \
		echo "==> web/node_modules not found, using existing web/dist bundle..."; \
	elif command -v npm >/dev/null 2>&1; then \
		echo "==> Installing frontend dependencies and building React SPA..."; \
		(cd web && npm ci && npm run build); \
	else \
		echo "ERROR: npm and web/dist bundle not found" >&2; \
		exit 1; \
	fi

build: build-web ## Build the static gateway binary with embedded React SPA
	@echo "==> Building $(BINARY_NAME)..."
	go build -ldflags="-s -w" -o $(BINARY_NAME) ./cmd/faradaiwire

init-config: ## Initialize local config file from config.example.yaml if missing
	@target="$(or $(CONFIG_FILE),config.yaml)"; \
	if [ ! -f "$$target" ]; then \
		echo "==> Initializing $$target from config.example.yaml..."; \
		cp config.example.yaml "$$target"; \
	fi

run: build ## Build and run gateway (Single-Command Start)
	@echo "==> Starting FaradAiWire on Ingress (:$(or $(PORT),19410)) and Admin (:$(or $(ADMIN_PORT),19415))..."
	$(RUN_ENV) ./$(BINARY_NAME) run $(RUN_FLAGS)

dev: ## Run directly with go run (quick developer iteration)
	$(RUN_ENV) go run ./cmd/faradaiwire run $(RUN_FLAGS)

dev-web: ## Run the Vite development server with Hot Module Reloading (HMR)
	@echo "==> Starting Vite development server on :$${FARADAI_WIRE_WEB_DEV_PORT:-19418}..."
	@cd web && $(if $(ADMIN_PORT),FARADAI_WIRE_ADMIN_PORT=$(ADMIN_PORT),) npm run dev

run-local: build ## Build and run isolated local gateway (:29410 / :29415)
	@echo "==> Starting isolated FaradAiWire (FARADAI_WIRE_HOME=$(LOCAL_HOME)) on Ingress (:$(LOCAL_PORT)) and Admin (:$(LOCAL_ADMIN_PORT))..."
	@cfg_flag=""; if [ -f "$(LOCAL_CONFIG)" ]; then cfg_flag="--config $(LOCAL_CONFIG)"; fi; \
	FARADAI_WIRE_HOME="$(LOCAL_HOME)" ./$(BINARY_NAME) run $$cfg_flag --port $(LOCAL_PORT) --admin-port $(LOCAL_ADMIN_PORT)

dev-local: ## Run isolated local gateway via go run (:29410 / :29415)
	@echo "==> Starting isolated FaradAiWire via go run (FARADAI_WIRE_HOME=$(LOCAL_HOME)) on Ingress (:$(LOCAL_PORT)) and Admin (:$(LOCAL_ADMIN_PORT))..."
	@cfg_flag=""; if [ -f "$(LOCAL_CONFIG)" ]; then cfg_flag="--config $(LOCAL_CONFIG)"; fi; \
	FARADAI_WIRE_HOME="$(LOCAL_HOME)" go run ./cmd/faradaiwire run $$cfg_flag --port $(LOCAL_PORT) --admin-port $(LOCAL_ADMIN_PORT)

dev-web-local: ## Run Vite HMR targeting the isolated local Admin port (:29415)
	@echo "==> Starting Vite development server on :$(LOCAL_WEB_DEV_PORT) (Admin proxy -> :$(LOCAL_ADMIN_PORT))..."
	@cd web && FARADAI_WIRE_ADMIN_PORT=$(LOCAL_ADMIN_PORT) FARADAI_WIRE_WEB_DEV_PORT=$(LOCAL_WEB_DEV_PORT) npm run dev

test: ## Run all unit and integration tests across packages
	@echo "==> Running tests..."
	go test -race -v ./internal/... ./pkg/... ./cmd/...

lint: ## Run static code analysis (go vet and golangci-lint if installed)
	@echo "==> Running go vet..."
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then \
		echo "==> Running golangci-lint..."; \
		golangci-lint run ./...; \
	else \
		echo "==> golangci-lint not found, skipping (optional)..."; \
	fi

clean: ## Remove build artifacts and temporary logs
	rm -f $(BINARY_NAME)
	rm -rf logs/*.jsonl
