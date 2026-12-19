#!/usr/bin/env bash
set -euo pipefail

echo "[SQBTC PREFLIGHT] Checking local build environment..."
MISSING=0

for cmd in cargo rustc go cc python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "  [FAIL] Missing required tool: $cmd"
    MISSING=1
  else
    echo "  [OK]   $cmd -> $(command -v "$cmd")"
  fi
done

if [ -d /dev/shm ] && [ -w /dev/shm ]; then
  echo "  [OK]   /dev/shm is writable"
else
  echo "  [WARN] /dev/shm is not writable (cross-process SHM ring requires Linux /dev/shm)"
fi

if [ -f /proc/cpuinfo ]; then
  if grep -q "avx512f" /proc/cpuinfo; then
    echo "  [OK]   CPU supports AVX-512F (SIMD cosine similarity active)"
  else
    echo "  [INFO] AVX-512F not detected; Rust core will use deterministic scalar fallback"
  fi
fi

if [ "$MISSING" -ne 0 ]; then
  echo "[SQBTC PREFLIGHT] Install missing tools before building."
  exit 1
fi
echo "[SQBTC PREFLIGHT] All required build tools found."
