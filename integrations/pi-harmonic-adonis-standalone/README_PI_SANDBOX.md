# Standalone `.pi` Cascading Harmonic Adonis Sandbox

## Scope & Architecture
- **100% Standalone & Offline:** Zero shared code with the multi-rail `SQBTC` bundle, zero `/dev/shm` usage, and zero external network calls.
- **Cascading Harmonic Adonis Engine:** Computes deterministic $\pi$-derived harmonic ratios (`cascading_harmonic_adonis_ratio`) and packs 56-byte `.pi` test payloads (`encode_pi_rail_payload_56`) backed by a local SQLite WAL ledger (`pi_sandbox_events`).
- **Sandbox vs. Mainnet Boundary:** Models harmonic ratios and local quarantine states cleanly, while treating live Pi Mainnet settlement and tier-1 exchange liquidity as separate external prerequisites.
