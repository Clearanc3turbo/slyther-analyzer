# SQBTC Air-Gapped Rust & Go Stack (v3 — Solver Replan Resolver)

Includes all concurrency, shared-memory IPC, ML-DSA-65 session attestation, HTTP gateway, benchmarks, and the single-call Rust-to-Go `sqbtc_resolve_replan` solver replan resolver.

## Replan Actions
- `REPLAN_ACCEPT_COMMIT` (0): Nominal timing (`<= 1709` cycles), EMA drift within `1.5%`, swap fidelity `>= 0.95`, `trust_level == 1` -> commits WAL row, signs ML-DSA-65 tip, publishes to `/dev/shm/sqbtc_raw_ring` with `tool_dispatch_allowed = 1`.
- `REPLAN_ISOLATE_UNTRUSTED` (1): Valid timing & fidelity with `trust_level == 0` -> commits isolated WAL row, signs ML-DSA-65 tip, publishes frame with `tool_dispatch_allowed = 0`.
- `REPLAN_THROTTLE_RESAMPLE` (2): Moderate cycle overshoot (`1710..2136`) with drift within `1.5%` and valid fidelity -> blocks dispatch without mutating Merkle chain.
- `REPLAN_QUARANTINE_DROP` (3): Drift ratio `> 1.5%`, `cycles > 2136`, or fidelity `< 0.95` -> blocks dispatch and preserves intact Merkle chain.

## HTTP Endpoints
- `GET /health`
- `GET /pk`
- `POST /ingest`
- `POST /replan`
- `GET /verify`
