# Security Review Summary

- **Review date:** 2026-12-08
- **Baseline analyzer revision:** `588be722e2c8825dda4e80c2885e9e69dcdc7145`
- **Context-classification update:** `a3d91aa`
- **Foundry snapshot:** `e57b04c` (`/tmp/foundry-rescan-20261208`)

## Scope and limitations

This review reports heuristic candidates from full-tree scans of the Slyther
Analyzer repository and the Foundry snapshot. The analyzer includes benchmarks,
fixtures, and tests by default. Its `warning` findings are summarized as
**MEDIUM** and its low-confidence `note` findings as **LOW**; the numeric
confidence values below are approximate translations of the analyzer's
categorical confidence, not calibrated probabilities.

These are review candidates, not confirmed vulnerabilities. The two Slyther
Bitcoin candidates and its EVM/Cosmos candidates are in synthetic benchmark
files. Findings from tests, fixtures, and benchmarks remain visible but are
now emitted as low-confidence notes rather than production-severity warnings.
No contract or network configuration was changed, and analyzer output does not
secure a deployed contract, transaction, node, or network.

## Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | ⚪ LOW | Foundry snapshot (26 matches across testdata and test files) | Multiple | `SLYTHER-EVM-001`: `tx.origin` comparisons retained for authorization review. | 2/10 |
| 2 | ⚪ LOW | Foundry snapshot (186 matches across multiple files) | Multiple | `SLYTHER-EVM-002`: `delegatecall` target and storage-context review candidates. | 2/10 |
| 3 | ⚪ LOW | Foundry snapshot (18 matches across multiple files) | Multiple | `SLYTHER-EVM-003`: `selfdestruct` fork-specific behavior review candidates. | 2/10 |
| 4 | ⚪ LOW | Foundry snapshot (67 matches across multiple files) | Multiple | `SLYTHER-EVM-004`: Solidity external value transfers flagged for checks-effects-interactions and reentrancy-guard review. | 2/10 |
| 5 | ⚪ LOW | `benchmarks/cosmos_address.go` | 4 | `SLYTHER-COSMOS-001`: Bech32 address conversion error handling review; synthetic benchmark. | 2/10 |
| 6 | ⚪ LOW | `benchmarks/evm_tx_origin.sol` | 3 | `SLYTHER-EVM-001`: `tx.origin` authorization pattern; synthetic benchmark. | 2/10 |
| 7 | ⚪ LOW | `benchmarks/bitcoin_script.py` | 1, 4 | `SLYTHER-BTC-001`: Bitcoin opcode review candidates; synthetic benchmark. | 2/10 |

After the context-classification update, the Slyther Analyzer scan produced 4
low-confidence notes and the Foundry scan produced 297 low-confidence notes;
neither scan produced warning-level findings. No `SLYTHER-NET-001` public-bind
candidates were reported. Notes do not fail the analyzer's default warning
threshold.

## Recommended handling

Manually verify candidates in their source context before treating them as
security defects. Do not infer exploitability from counts: the delegatecall,
selfdestruct, and value-transfer rules intentionally request review and can
match safe code.
