.PHONY: all ci ci-rust guard hooks security-check fmt fmt-check clippy test test-release \
	build-wasm build-wasm-verifier wasm-size wasm-size-check docs-check bench clean

# ─────────────────────────────────────────────────────────────────────────────
# Dev default: type `make` to format in place, lint, test, and build WASM.
# ─────────────────────────────────────────────────────────────────────────────
all: fmt clippy test build-wasm

# ─────────────────────────────────────────────────────────────────────────────
# Local CI mirror — run `make ci` before pushing to reproduce the GitHub
# Actions pipeline locally (.github/workflows/ci.yml + docs-checker.yml).
#   ci-rust : security scan + the Rust workflow only (no Node/pnpm required)
#   ci      : ci-rust plus the docs-site build (needs pnpm + network)
# ─────────────────────────────────────────────────────────────────────────────
ci: ci-rust docs-check
	@echo "✅ Local CI mirror passed (Rust + docs)."

ci-rust: security-check fmt-check clippy test-release wasm-size-check
	@echo "✅ Rust CI checks passed."

# ── Contributor Guard ────────────────────────────────────────────────────────
# Mirrors .github/workflows/contributor-guard.yml. Compares your branch against
# origin/main (override with BASE=<ref>). PR title/body checks run in CI only.
BASE ?= origin/main
guard:
	@echo "Running contributor guard against $(BASE)..."
	python3 scripts/contributor-guard.py --self-test
	python3 scripts/contributor-guard.py --base $(BASE)
	$(MAKE) fmt-check

# Install repository-managed git hooks (pre-push formatting check).
hooks:
	git config core.hooksPath .githooks
	@echo "✅ Installed git hooks (.githooks). Run 'git push --no-verify' to bypass if needed."

# ── Security / Malware Scan ──────────────────────────────────────────────────
security-check:
	@echo "Scanning repository for hidden payloads & dropper files..."
	python3 scripts/check-malware.py

# ── Formatting ───────────────────────────────────────────────────────────────
fmt:
	@echo "Formatting source (in place)..."
	cargo fmt --all

# CI runs `--check`: verify formatting without modifying files (fails on diff).
fmt-check:
	@echo "Checking formatting (CI mode)..."
	cargo fmt --all -- --check

# ── Linting ──────────────────────────────────────────────────────────────────
clippy:
	@echo "Running strict clippy lints..."
	cargo clippy --all-targets --all-features -- -D warnings

# ── Tests ────────────────────────────────────────────────────────────────────
test:
	@echo "Running test suite..."
	cargo test

# CI runs the test suite in release mode.
test-release:
	@echo "Running test suite (release)..."
	cargo test --release

# ── WASM ─────────────────────────────────────────────────────────────────────
build-wasm:
	@echo "Building Soroban WASM contracts..."
	@set -e; \
	for dir in contracts/*/; do \
		[ -f "$$dir/Cargo.toml" ] || continue; \
		contract=$$(basename "$$dir"); \
		echo "  Building $$contract..."; \
		SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 cargo build --target wasm32v1-none --release -p "$$contract"; \
	done


# CI builds the verifier-sample contract specifically.
build-wasm-verifier:
	@echo "Building verifier-sample contract WASM..."
	SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 cargo build --target wasm32v1-none --release -p verifier-sample

# Report sizes of all contract WASM artifacts in the release directory.
# The core math module target is < 12 KB per issue #4.
wasm-size: build-wasm
	@echo "=== WASM binary sizes ==="
	@find target/wasm32v1-none/release -maxdepth 1 -name '*.wasm' \
		| while read f; do \
			size=$$(wc -c < "$$f"); \
			kb=$$(echo "scale=2; $$size/1024" | bc); \
			echo "  $$size bytes ($$kb KB)  $$f"; \
		done
	@echo "Target: core math module < 12 KB"

# Enforce the 64 KB Soroban contract limit on every contract, exactly like CI.
wasm-size-check: build-wasm
	@set -e; \
	MAX=65536; \
	for dir in contracts/*/; do \
		[ -f "$$dir/Cargo.toml" ] || continue; \
		contract=$$(basename "$$dir"); \
		artifact=$$(echo "$$contract" | tr '-' '_'); \
		wasm="target/wasm32v1-none/release/$$artifact.wasm"; \
		if [ ! -f "$$wasm" ]; then \
			echo "❌ Error: $$wasm not found!"; exit 1; \
		fi; \
		size=$$(stat -c%s "$$wasm"); \
		echo "WASM size: $$contract = $$size bytes / $$MAX bytes max"; \
		if [ $$size -ge $$MAX ]; then \
			echo "❌ CRITICAL: $$contract WASM exceeds 64KB limit ($$size bytes)"; exit 1; \
		else \
			echo "✅ SUCCESS: $$contract = $$size bytes — within limit"; \
		fi; \
	done

# ── Docs site ────────────────────────────────────────────────────────────────
# Mirrors the buildable part of docs-checker.yml: install frozen deps and run
# the Next.js docs-site build (regenerates API docs via the prebuild script).
# Requires pnpm to be installed.
docs-check:
	@echo "Building docs site (frontend)..."
	cd frontend && pnpm install --frozen-lockfile && pnpm run build

# ── Misc ─────────────────────────────────────────────────────────────────────
bench:
	@echo "Running Instruction Cost Benchmarks..."
	cargo test --bench instruction_cost --release -- --nocapture

clean:
	cargo clean
