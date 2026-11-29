# Foundry source scan

## Scope and method

- Repository: <https://github.com/Clearanc3turbo/foundry>
- Scanned revision: `e57b04c3f0492ad18c9c2ea5a64a50d0359297ce`
- Scan date: 2026-11-29 (UTC)
- Method: Slyther Analyzer 1.0.1 CLI, source-only directory scan
- Target inventory: 2,244 tracked files; 1,677 files with extensions recognized by the scanner; clone size 52 MB
- No Foundry code was built, run, or tested. No deployed service was probed.

The scan was run once with an absolute checkout path, then repeated with a relative
target path so the final SARIF locations are portable. Both successful invocations
are recorded in `audit.jsonl`; the final record corresponds to `foundry.sarif`.

## Results

The analyzer emitted 355 warning-level pattern matches:

| Rule | Matches | Pattern |
| --- | ---: | --- |
| `SLYTHER-EVM-001` | 143 | `tx.origin` |
| `SLYTHER-EVM-002` | 193 | `delegatecall(` |
| `SLYTHER-EVM-003` | 19 | `selfdestruct(` / `suicide(` |

All 355 matches are in paths identified as test data, tests, fixtures, or repros.
The scan reported no matches in the 17 tracked Solidity files outside those
path categories. These are textual heuristic matches, not verified vulnerabilities;
fixture code may intentionally contain the patterns.

## Coverage limits

Foundry describes itself as a Rust toolkit. The checkout contains 992 tracked Rust
files, but Slyther Analyzer 1.0.1 has no substantive Rust security rules; its only
Rust rule looks for Bitcoin script opcode names. Consequently, this run does not
meaningfully assess Foundry's Rust implementation or establish that it is secure.
The Solidity rules are also syntax-pattern checks without control-flow, data-flow,
or authorization-context analysis.

## Toolset validation

- `pytest -q` in the Slyther Analyzer workspace: **15 passed** (3.40 seconds).
- The CLI completed both scans and returned its expected findings exit status (`1`).
- The final output parses as SARIF 2.1.0, contains all 355 findings, and uses
  relative artifact paths.
- The final audit entry is marked verified and its output SHA-256 matches the
  saved SARIF file.
- Ran the documented `scan benchmarks` and `agent benchmarks` commands as a
  smoke test. Each reported 4 benchmark matches and returned exit status `1`
  because findings were present. Their audit records and agent SARIF output are
  saved at the repository root as `audit.jsonl` and `slyther-analyzer.sarif`.

## Artifacts and integrity

- [`foundry.sarif`](./foundry.sarif): full machine-readable findings.
- [`audit.jsonl`](./audit.jsonl): both scan invocations, timestamps, status,
  finding count, and target/output hashes.

Final analyzer directory hash: `342622ac98ede5bb48038d2e20a4996a48eca1b88233b1c41ea7da32f9e55d13`

Final SARIF SHA-256: `2a20dab4568714dda7ec82e640918f7af5fb286b22c56ff68c27e56c400e1202`
