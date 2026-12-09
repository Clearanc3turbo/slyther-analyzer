#!/usr/bin/env bash
set -euo pipefail

ZIP_NAME="${1:-sqbtc_rust_go_stack_classical.zip}"
WORK_DIR="${2:-sqbtc_verify_run}"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"

echo "[1/5] Unpacking $ZIP_NAME into $WORK_DIR..."
unzip -q "$ZIP_NAME" -d "$WORK_DIR"
REPO_DIR="$WORK_DIR/sqbtc"
cd "$REPO_DIR"

echo "[2/5] Running grounded LLM agent + tamper/roundtrip unittests..."
python3 sqbtc_grounded_agent.py
python3 -m unittest sqbtc_grounded_agent.py

echo "[3/5] Running classical forecaster under socket-disabled air-gap check..."
python3 python_agent/classical_llm_framework.py

echo "[4/5] Running preflight + polyglot build..."
chmod +x build_sqbtc.sh preflight_check.sh
./build_sqbtc.sh

echo "[5/5] Running race-checked tests & benchmarks..."
make test
make bench

echo "[DONE] All verification stages passed for $ZIP_NAME."
