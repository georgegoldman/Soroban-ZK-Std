.PHONY: all ci ci-rust guard hooks security-check fmt fmt-check clippy test test-release \
	build-wasm build-wasm-verifier wasm-size wasm-size-check docs-check bench clean help

# ─────────────────────────────────────────────────────────────────────────────
# Dev default: type `make` to format in place, lint, test, and build WASM.
# ─────────────────────────────────────────────────────────────────────────────
all: fmt clippy test build-wasm ## Format, lint, test, and build WASM (default)

# ─────────────────────────────────────────────────────────────────────────────
# Local CI mirror — run `make ci` before pushing to reproduce the GitHub
# Actions pipeline locally (.github/workflows/ci.yml + docs-checker.yml).
#   ci-rust : security scan + the Rust workflow only (no Node/pnpm required)
#   ci      : ci-rust plus the docs-site build (needs pnpm + network)
# ─────────────────────────────────────────────────────────────────────────────
ci: ci-rust docs-check ## Run full local CI mirror (Rust + docs); needs pnpm
	@echo "✅ Local CI mirror passed (Rust + docs)."

ci-rust: security-check fmt-check clippy test-release wasm-size-check ## Run Rust-only CI checks (no Node/pnpm required)
	@echo "✅ Rust CI checks passed."

# ── Contributor Guard ────────────────────────────────────────────────────────
# Mirrors .github/workflows/contributor-guard.yml. Compares your branch against
# origin/main (override with BASE=<ref>). PR title/body checks run in CI only.
BASE ?= origin/main
guard: ## Run contributor-guard checks against origin/main (override with BASE=<ref>)
	@echo "Running contributor guard against $(BASE)..."
	python3 scripts/contributor-guard.py --self-test
	python3 scripts/contributor-guard.py --base $(BASE)
	$(MAKE) fmt-check

hooks: ## Install repository-managed git hooks (pre-push formatting check)
	git config core.hooksPath .githooks
	@echo "✅ Installed git hooks (.githooks). Run 'git push --no-verify' to bypass if needed."

# ── Security / Malware Scan ──────────────────────────────────────────────────
security-check: ## Scan the repository for hidden payloads and dropper files
	@echo "Scanning repository for hidden payloads & dropper files..."
	python3 scripts/check-malware.py

# ── Formatting ───────────────────────────────────────────────────────────────
fmt: ## Format all Rust source files in place
	@echo "Formatting source (in place)..."
	cargo fmt --all

fmt-check: ## Check Rust formatting without modifying files (CI mode; fails on diff)
	@echo "Checking formatting (CI mode)..."
	cargo fmt --all -- --check

# ── Linting ──────────────────────────────────────────────────────────────────
clippy: ## Run strict Clippy lints (-D warnings)
	@echo "Running strict clippy lints..."
	cargo clippy --all-targets --all-features -- -D warnings

# ── Tests ────────────────────────────────────────────────────────────────────
test: ## Run the test suite in debug mode
	@echo "Running test suite..."
	cargo test

test-release: ## Run the test suite in release mode (used by CI)
	@echo "Running test suite (release)..."
	cargo test --release

# ── WASM ─────────────────────────────────────────────────────────────────────
build-wasm: ## Build all Soroban WASM contracts
	@echo "Building Soroban WASM contracts..."
	cargo build --target wasm32v1-none --release -p shielded-asset-template -p verifier-sample


build-wasm-verifier: ## Build the verifier-sample contract WASM only (used by CI)
	@echo "Building verifier-sample contract WASM..."
	cargo build --target wasm32v1-none --release -p verifier-sample

wasm-size: build-wasm ## Report sizes of all contract WASM artifacts in the release directory
	@echo "=== WASM binary sizes ==="
	@find target/wasm32v1-none/release -maxdepth 1 -name '*.wasm' \
		| while read f; do \
			size=$$(wc -c < "$$f"); \
			kb=$$(echo "scale=2; $$size/1024" | bc); \
			echo "  $$size bytes ($$kb KB)  $$f"; \
		done
	@echo "Target: core math module < 12 KB"

wasm-size-check: build-wasm-verifier ## Enforce the 64 KB Soroban contract limit on verifier-sample
	@WASM=target/wasm32v1-none/release/verifier_sample.wasm; \
	if [ ! -f "$$WASM" ]; then \
		echo "❌ Error: $$WASM not found!"; exit 1; \
	fi; \
	SIZE=$$(wc -c < "$$WASM"); MAX=65536; \
	echo "WASM size: $$SIZE bytes / $$MAX bytes max"; \
	if [ $$SIZE -gt $$MAX ]; then \
		echo "❌ CRITICAL: WASM exceeds 64KB limit ($$SIZE bytes)"; exit 1; \
	else \
		echo "✅ SUCCESS: $$SIZE bytes — within limit"; \
	fi

# ── Docs site ────────────────────────────────────────────────────────────────
docs-check: ## Build the Next.js docs site (requires pnpm + network)
	@echo "Building docs site (frontend)..."
	cd frontend && pnpm install --frozen-lockfile && pnpm run build

# ── Misc ─────────────────────────────────────────────────────────────────────
bench: ## Run instruction cost benchmarks
	@echo "Running Instruction Cost Benchmarks..."
	cargo test --bench instruction_cost --release -- --nocapture

clean: ## Remove all Cargo build artifacts
	cargo clean

help: ## List all available targets with their descriptions
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
