# Slyther Analyzer

Open-source Python static security scanner for smart contract and blockchain codebases, emitting **SARIF v2.1.0** for GitHub Code Scanning.

## Install & Run

```bash
pip install slyther-analyzer
slyther-analyzer scan benchmarks --format sarif --output results.sarif
# Optional production-only scan
slyther-analyzer scan . --exclude-tests --format sarif --output production.sarif
pytest
```

For MCP support:

```bash
pip install "slyther-analyzer[mcp]"
```

Python 3.10 through 3.14 are supported and tested runtimes. The CLI uses exit code `0`
for a clean scan, `1` when findings are present, and `2` for invalid targets.
Directory scans include tests, fixtures, and benchmarks by default, preserving the
original full-tree coverage. Use `--exclude-tests` for a production-only scan. Rules
cover Solidity, Go, Python, Rust, JavaScript, and TypeScript. Findings are heuristic
review candidates, not proof of exploitability.
Findings in test, fixture, and benchmark paths remain visible but are reported as
low-confidence notes rather than production-severity warnings.
The analyzer also flags raw Solidity value transfers for reentrancy-wrapper review
and wildcard network binds for authentication/firewall review. It reports these
patterns; it does not rewrite contracts or secure a running node or network.

## GitHub Actions Agent

Use the repository as an agent in pull requests or pushes:

```yaml
- uses: Clearanc3turbo/slyther-analyzer@main
  with:
    target: .
    output: slyther-analyzer.sarif
    include-tests: true # Optional: scan tests, fixtures, benchmarks, and testdata
```

The agent scans changed source files on pull requests, writes a GitHub Step Summary,
publishes workflow annotations, and returns the SARIF path plus finding count as outputs.
On each push, the repository workflow uploads the SARIF results and a detailed JSONL
audit log as downloadable artifacts. The MCP test dependency is installed in CI so its
integration test runs rather than being skipped.

## MCP Agent

Install the MCP extra, then use the server from VS Code or another MCP client:

```bash
pip install -e ".[mcp]"
slyther-analyzer-mcp
```

VS Code discovers the workspace server from `.vscode/mcp.json`. The server exposes
`scan_target`, `scan_changed_files`, and `agent_status` tools.

## Verified audit logging

All CLI, GitHub Agent, and MCP scan operations write structured JSON audit records.
Set `SLYTHER_AUDIT_LOG=/path/to/audit.jsonl`, or pass `--log-file` to a CLI command:

```bash
slyther-analyzer scan benchmarks --log-file audit.jsonl
slyther-analyzer agent benchmarks --log-file audit.jsonl
```

Records include UTC timestamps, operation/status, target and output SHA-256 hashes,
finding counts, and a `verified` success marker.

## Local webhook ledger foundation

The optional local foundation for the AegisHeal CI roadmap verifies GitHub's
`X-Hub-Signature-256` header before recording a delivery. It uses a persistent
SQLite database in WAL mode, rejects reused delivery IDs with different content,
and verifies a SHA-256 hash chain over the stored payloads:

```python
from slyther_analyzer.webhook_ledger import SQLiteWebhookLedger

ledger = SQLiteWebhookLedger("aegisheal-webhooks.sqlite3", secret)
is_new = ledger.accept_delivery(
    delivery_id,
    event_type,
    raw_request_body,
    signature_header,
)
ledger.verify_chain()
```

This is a storage and verification library only; it does not start an HTTP server,
exchange GitHub tokens, or publish changes. Keep the webhook secret outside the
repository and the ledger file on persistent local storage.
## Post-quantum ERC-721 mint

The `contracts/PostQuantumERC721.sol` contract provides owner-controlled ERC-721
minting and stores an externally generated SPHINCS+ signature on-chain for each
token. `metadata/post-quantum.json` is the fixed metadata document used by the
contract.

Deployment and minting use Foundry and require a Sepolia RPC URL plus an account
private key supplied through environment variables; private keys are never written
to repository files:

```bash
SEPOLIA_RPC_URL=https://ethereum-sepolia.example \
DEPLOYER_PRIVATE_KEY="$DEPLOYER_PRIVATE_KEY" \
RECIPIENT=0x0000000000000000000000000000000000000000 \
METADATA_URI=https://example.com/post-quantum.json \
SPHINCS_SIGNATURE_HEX=0x00 \
CONTRACT_ADDRESS=0x0000000000000000000000000000000000 \
./scripts/mint-post-quantum.sh
```

Do not use the placeholder recipient or signature values. Generate a real
SPHINCS+ signature off-chain, publish real metadata, and set `CONTRACT_ADDRESS`
after deployment. Omit `CONTRACT_ADDRESS` on the first run to deploy the contract.

## Layout

- `src/slyther_analyzer/` — CLI entry point, heuristic rule scanner, and SARIF v2.1.0 emitter.
- `benchmarks/` — Synthetic EVM and Cosmos benchmark fixtures and expected results.
- `action.yml` and `.github/workflows/slyther-analyzer.yml` — GitHub Action and PR scanning workflow.
- `tests/` — Regression tests for benchmark detection, SARIF structure, and CLI exit codes.
- `integrations/` — Manifest-driven reference integration control plane; audit all registered components with `slyther-analyzer integrations`. See [integrations/README.md](integrations/README.md).

## License

MIT License

Copyright (c) 2026 Daniel James Reid
