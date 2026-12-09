#!/usr/bin/env bash
set -euo pipefail

ADDR="${1:-127.0.0.1:8080}"

curl -s -X POST "http://${ADDR}/replan" \
  -H 'Content-Type: application/json' \
  -d '{
    "frame": {"token_id": 1001, "timing_cycles": 1700, "payload_len": 64, "trust_level": 1},
    "measured_elapsed_ns": 17000,
    "stored_state": [0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25],
    "live_state":   [0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25,0.25]
  }'
echo
