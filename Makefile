.PHONY: build clean install-deps

# Default target
build: crowdsec_wasm_bouncer.wasm

# Install required Rust targets and tools
install-deps:
	rustup target add wasm32-wasip1

# Build the WASM module
crowdsec_wasm_bouncer.wasm: Cargo.toml build.rs .cargo/config.toml src/lib.rs src/config.rs src/plugin.rs src/http.rs src/network.rs
	cargo build --target wasm32-wasip1 --release

# Clean build artifacts
clean:
	cargo clean
# Run tests
test:
	cargo test

# Check code formatting
fmt:
	cargo fmt --check

# Run clippy linting
clippy:
	cargo clippy -- -D warnings

docker-build:
	docker build -t crowdsec-wasm-bouncer:latest .

extract-wasm:
	docker create --name wasm-extract crowdsec-wasm-bouncer:latest
	docker cp wasm-extract:/plugin.wasm ./plugin.wasm
	docker rm wasm-extract

docker-up:
	cd tests && docker compose up -d --wait
	@sleep 5

docker-down:
	cd tests && docker compose down -v

# Integration tests
integration-test: crowdsec_wasm_bouncer.wasm docker-up
	cd tests && docker compose restart envoy envoy-async envoy-failopen envoy-lapi envoy-slowappsec
	@sleep 2
	cd tests && bash run_tests.sh; ret=$$?; exit $$ret

# Requires Python h2 and Docker or Podman; all backends are isolated test fixtures
network-integration-test: crowdsec_wasm_bouncer.wasm
	python3 tests/network_integration.py
