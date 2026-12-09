# SQ-NET & SQBTC-36L-V1 Sovereign Offline Archive

Contents:
- `cipher/sqbtc_36l_ref.py`: Reference Python implementation & verified 36-limb (`288`-byte) vector (`SQBTC-36L-V1`)
- `cipher/sqbtc_36l.hpp`: Portable C++23 36-limb ARX-chained implementation (`zero /dev/shm`)
- `cipher/sqbtc_36l.rs`: `#![no_std]` Rust 36-limb ARX-chained implementation
- `minting/slyther_36l_minter.py`: Slyther-Analyzer pre-mint gate + LedgerSentryGuard-style SQLite WAL Merkle minter
- `minting/LedgerSentryGuard.sol`: Solidity guard and 36-limb digest event skeleton
- `wallet/sqnet_adonis_ccw_wallet.py`: Cascading Harmonic Adonis counter-clockwise (`315° -> 360°/0°`) passphrase & wallet generator
- `sources/context_sources_archive.md`: Compiled reference notes and architectural excerpts from the session context

The Python minter and wallet generator are demonstration-only and are not
production cryptography or token issuance. A separate [capped ERC-20 reference
package](./production-erc20/README.md) uses OpenZeppelin contracts, role-gated
minting, a supply cap, delayed admin transfer, and pause controls. It has no
deployment script; chain configuration, custody setup, and independent audit
remain prerequisites for any production use.
