default: build

all: test

test: build
	cargo test

# Mirrors the root Makefile (`make build-wasm-verifier`): same Protocol 25
# target and same workspace package, so a local build matches what CI checks.
build:
	cargo build --target wasm32v1-none --release -p verifier-sample
	@ls -l target/wasm32v1-none/release/verifier_sample.wasm

fmt:
	cargo fmt --all

clean:
	cargo clean
