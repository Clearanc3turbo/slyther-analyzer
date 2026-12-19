# Integrated Reference Architecture

These are independent reference bundles supplied for this repository. They are
registered in [manifest.json](manifest.json) and audited through one shared
control plane. The analyzer reads the manifest, scans each registered component
with the same rule engine, and emits a component inventory plus JSON or SARIF
findings:

```bash
slyther-analyzer integrations
slyther-analyzer integrations integrations/manifest.json --format sarif \
  --output integrations-report.sarif
```

The shared flow is:

```text
Reference bundles -> manifest/catalog -> Slyther static analyzer -> JSON/SARIF -> human review
```

This integrates the artifacts for cataloging and consistent security review. It
does not merge their separate runtimes, ledgers, cryptographic assumptions, or
network interfaces into a transaction-processing service.

| Directory | Contents |
| --- | --- |
| `sqbtc-multi-rail/` | Multi-rail Python prototype, source notes, and exchange-readiness roadmap. |
| `sq-net-sovereign/` | 36-limb Python/C++/Rust references, local minting ledger and Solidity guard skeleton, and wallet-key derivation demo. |
| `sqbtc-rust-go-stack-v3/` | Earlier Rust/Go/Python SQBTC stack generation. |
| `sqbtc-rust-go-stack-classical-v6/` | Later classical Rust/Go/Python stack generation, retained separately for comparison. |
| `pi-harmonic-adonis-standalone/` | Earlier standalone `.pi` sandbox and its own notes. |
| `pi-harmonic-adonis-rail-v2/` | Pi v2 rail implementation and manifest. The separately supplied `.py` attachment is byte-identical and is stored once. |
| `sqsp-hqca-64sqsa-userspace/` | Rust/Python userspace pipeline and its manifest. |

Each bundle retains its internal file layout and documentation. The two SQBTC
stack versions are intentionally not merged because their interfaces and
implementations differ. Their registered `reference_only` status means the
orchestrator statically inspects their source; it does not import Python modules,
build Rust or Go, start HTTP services, access their ledgers, or execute scripts.

## Safety and verification boundary

These are experimental prototypes, not production wallet, custody, cryptography,
or token-issuance implementations. In particular, the wallet demo derives and
prints key material from a fixed demonstration input; never use it with real
funds, secrets, or production credentials. The local minter is not a production
on-chain issuance system. Other bundles include build scripts, shared-memory
components, and HTTP handlers; review those files before running or building
them. Nothing in this directory is automatically executed.

The analyzer inspects supported source files here, but its heuristic findings
are review candidates and do not establish that a bundle is safe or secure.
Transaction dispatch, external network access, and key-material access are
explicitly outside the shared control plane. Components must undergo independent
cryptographic, operational, and product review before any separate deployment.
