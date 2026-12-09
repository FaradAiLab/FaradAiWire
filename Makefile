.PHONY: all build build-web run dev dev-web test lint clean help init-config

BINARY_NAME=faradaiwire
CONFIG_FILE ?=
RUN_CONFIG_FLAG = $(if $(CONFIG_FILE),--config $(CONFIG_FILE),)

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
	@echo "==> Starting FaradAiWire on Ingress (:19410) and Admin (:19415)..."
	./$(BINARY_NAME) run $(RUN_CONFIG_FLAG)

dev: ## Run directly with go run (quick developer iteration)
	go run ./cmd/faradaiwire run $(RUN_CONFIG_FLAG)

dev-web: ## Run the Vite development server with Hot Module Reloading (HMR)
	@echo "==> Starting Vite development server on :$${FARADAI_WIRE_WEB_DEV_PORT:-19418}..."
	@cd web && npm run dev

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
