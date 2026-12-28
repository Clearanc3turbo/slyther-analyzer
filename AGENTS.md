# Slyther Analyzer Agent Instructions

## Project

Slyther Analyzer is a deterministic Python static security scanner for EVM,
Cosmos SDK, and Bitcoin codebases. It produces SARIF v2.1.0 reports and provides
CLI, GitHub Action, and MCP interfaces.

## Source of Truth

- `src/slyther_analyzer/` contains the implementation.
- `tests/` contains the pytest suite.
- `benchmarks/` contains scanner fixtures.
- `pyproject.toml` contains package metadata and pytest configuration.
- `.vscode/mcp.json` contains the workspace MCP server configuration.

## Development

- Use Python 3.10 or newer.
- Install development dependencies with `pip install -e ".[dev,mcp]"`.
- Run the focused test suite with `pytest tests`.
- Run a CLI smoke scan with
  `python -m slyther_analyzer.cli scan benchmarks --format sarif --output /tmp/slyther.sarif`.

## Change Guidelines

- Keep CLI, GitHub Action, and MCP behavior consistent.
- Preserve deterministic results and SARIF v2.1.0 validity.
- Add or update focused pytest coverage for behavior changes.
- Do not commit generated scans, reports, caches, credentials, or local Refact
  state under `.refact/`.
- Verify audit logging, exit codes, and output hashes when changing scan or
  reporting workflows.
