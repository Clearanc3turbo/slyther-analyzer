# Clearanc3turbo Repository Scan

## Scope and method

- Scan date: 2026-12-09 (UTC)
- Tool: Slyther Analyzer 1.0.1, source-only directory scan
- Test, fixture, and testdata paths were included.
- Repositories were shallow-cloned from the requested `master` branches. No code
  was built, executed, or tested, and no deployed service was probed.
- SARIF locations use repository-relative paths for portability.

| Repository | Scanned revision | Tracked files | Findings |
| --- | --- | ---: | ---: |
| [Clearanc3turbo/forge-std](https://github.com/Clearanc3turbo/forge-std) | `15b2df92a05d4d2f76a06653872fefb287e0e01c` | 72 | 4 |
| [Clearanc3turbo/foundry](https://github.com/Clearanc3turbo/foundry) | `e57b04c3f0492ad18c9c2ea5a64a50d0359297ce` | 2,244 | 297 |

Both repositories are forks of the corresponding `foundry-rs` repositories.

## Results

### forge-std

The analyzer reported four low-confidence notes:

- Two `SLYTHER-EVM-004` matches in `src/StdCheats.sol` (lines 293 and 913).
  They are value transfers inside Foundry test helpers; review in that test
  utility context rather than treating them as confirmed application
  vulnerabilities.
- Two `SLYTHER-EVM-001` matches in `test/StdCheats.t.sol` (lines 627 and 632).

Full results: [forge-std.sarif](./forge-std.sarif).

### foundry

The analyzer reported 297 matches, all in test, fixture, or testdata paths:

| Rule | Matches |
| --- | ---: |
| `SLYTHER-EVM-001` | 26 |
| `SLYTHER-EVM-002` | 186 |
| `SLYTHER-EVM-003` | 18 |
| `SLYTHER-EVM-004` | 67 |

These are heuristic Solidity pattern matches, many of which are expected in
fixtures. They are not confirmed vulnerabilities. Full results:
[foundry.sarif](./foundry.sarif).

## Coverage limits

Foundry is primarily a Rust toolkit. This analyzer has no substantive Rust
memory-safety or general Rust security rules, so the 297 Solidity matches do not
meaningfully assess Foundry's Rust implementation. Neither scan establishes that
the scanned project is secure.

## Integrity

The source hash is SHA-256 over sorted tracked paths and file bytes from each
clean shallow checkout (path, NUL byte, file contents for each entry).

| Repository | Tracked source SHA-256 | Published SARIF SHA-256 |
| --- | --- | --- |
| forge-std | `19442742b84772b2eda9ca03c1144d0bf99440bec94b3b0bc416e38a36dc31c0` | `5a0b5d2d332990958c74aab08004d974e79e16c2465bdfbd914d7c114287fa0f` |
| foundry | `d72a738ac73baf531ddba4138d8ac3ff7fe1477652b0b804662743e124caa606` | `e56e7c31ecbc95f578fd735b1c4cbe7ae561fb36f5cba685a44d019af7365559` |
