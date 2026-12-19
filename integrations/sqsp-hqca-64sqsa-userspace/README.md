# SQSP-HQCA-64SQSA Userspace Bundle (64 Total Agents)

- **Profile:** `SQSP-HQCA-64SQSA` with **64 total agents** (`18D` + `18G` + `20TS` = 56 lattice stages + `MEND-1` + `AEGIS-3` + `OVERWATCH` + `CHRONICLE-2` + 4 open agent slots).
- **60-Cycle Wrapping vs. Quarantine:** Standard items run without quarantine; 60-cycle wrapping is used for multi-wallet address cycling (`wallet_cycle`) and quantum field layout proof runs (`field_proof`), while `MEND-1` fixes actual faults and re-injects along the chain.
- **Runtime:** Pure userspace with zero `/dev/shm`, zero bare-metal requirements, and local SQLite WAL (`PRAGMA journal_mode=WAL`).
