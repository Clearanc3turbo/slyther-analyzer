#!/usr/bin/env bash
set -euo pipefail

./preflight_check.sh

echo "[SQBTC] Building Rust core (staticlib + sqbtc_worker)..."
(cd rust_core && cargo build --release)

echo "[SQBTC] Building Go air-gapped controller & HTTP gateway..."
(cd go_controller && CGO_ENABLED=1 go build -ldflags="-s -w" -o ../sqbtc_daemon .)

echo "[SQBTC] Build complete."
echo "  Gateway/Controller: ./sqbtc_daemon (HTTP default 127.0.0.1:8080)"
echo "  SHM Consumer Worker: ./rust_core/target/release/sqbtc_worker"
