import importlib.util
import json
import sys
from pathlib import Path

import pytest

from slyther_analyzer.cli import main
from slyther_analyzer.sarif import sarif_document
from slyther_analyzer.scanner import scan_path


def load_slyd_module():
    module_path = Path(__file__).parents[1] / "slyther_analyzer" / "slyther_slyd.py"
    spec = importlib.util.spec_from_file_location("slyther_slyd_test", module_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_scanner_detects_evms_patterns(tmp_path):
    contract = tmp_path / "Treasury.sol"
    contract.write_text(
        "contract Treasury {\n"
        "  function transfer(address to) public { if (tx.origin == msg.sender) {} }\n"
        "  function destroy(address payable p) public { selfdestruct(p); }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scan_path(tmp_path)

    assert {finding.rule_id for finding in findings} == {
        "SLYTHER-EVM-001",
        "SLYTHER-EVM-003",
    }
    assert all(finding.line > 0 for finding in findings)


def test_scanner_is_deterministic_for_directory(tmp_path):
    (tmp_path / "b.sol").write_text("require(tx.origin != owner);", encoding="utf-8")
    (tmp_path / "a.sol").write_text("delegatecall(0);", encoding="utf-8")

    first = scan_path(tmp_path)
    second = scan_path(tmp_path)

    assert [(finding.path, finding.rule_id, finding.line) for finding in first] == [
        (finding.path, finding.rule_id, finding.line) for finding in second
    ]


def test_sarif_has_required_structure(tmp_path):
    contract = tmp_path / "Treasury.sol"
    contract.write_text("require(tx.origin == msg.sender);", encoding="utf-8")
    document = sarif_document(scan_path(tmp_path))

    assert document["version"] == "2.1.0"
    assert "$schema" in document
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "Slyther Analyzer"
    assert run["tool"]["driver"]["rules"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_cli_writes_sarif_and_returns_finding_status(tmp_path):
    contract = tmp_path / "Treasury.sol"
    contract.write_text("require(tx.origin == msg.sender);", encoding="utf-8")
    output = tmp_path / "results.sarif"

    assert main(["scan", str(contract), "--format", "sarif", "--output", str(output)]) == 1
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["runs"][0]["results"]


def test_cli_returns_zero_for_clean_target(tmp_path):
    contract = tmp_path / "Safe.sol"
    contract.write_text("contract Safe {}", encoding="utf-8")

    assert main(["scan", str(contract)]) == 0


def test_cli_returns_two_for_missing_target(tmp_path):
    assert main(["scan", str(tmp_path / "missing.sol")]) == 2


def test_benchmark_directory_reports_supported_ecosystems():
    findings = scan_path("benchmarks")
    rule_ids = {finding.rule_id for finding in findings}
    assert "SLYTHER-EVM-001" in rule_ids
    assert "SLYTHER-COSMOS-001" in rule_ids
    assert len(findings) == 2


def test_scanner_ignores_comments_strings_and_declarations(tmp_path):
    contract = tmp_path / "Example.sol"
    contract.write_text(
        "// tx.origin == owner; delegatecall(data); selfdestruct(payable(owner));\n"
        "contract Example {\n"
        '  string constant note = "tx.origin == owner;";\n'
        "  function delegatecall(bytes calldata) external pure returns (bool) { return true; }\n"
        "  function run(address target, bytes calldata data) external {\n"
        "    target.delegatecall(data);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scan_path(contract)

    assert [(finding.rule_id, finding.line) for finding in findings] == [
        ("SLYTHER-EVM-002", 6)
    ]


def test_scanner_distinguishes_ignored_cosmos_error_from_checked_result(tmp_path):
    source = tmp_path / "address.go"
    source.write_text(
        "package example\n"
        "func checked(raw string) {\n"
        "    address, err := sdk.AccAddressFromBech32(raw)\n"
        "    if err != nil { return }\n"
        "    _ = address\n"
        "}\n"
        "func ignored(raw string) {\n"
        "    _, _ = sdk.AccAddressFromBech32(raw)\n"
        "}\n"
        "func bare(raw string) {\n"
        "    sdk.AccAddressFromBech32(raw)\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scan_path(source)

    assert [finding.line for finding in findings] == [8, 11]


def test_directory_scan_excludes_test_fixtures_unless_requested(tmp_path):
    production = tmp_path / "contracts" / "Vault.sol"
    foundry_test = tmp_path / "contracts" / "Vault.t.sol"
    fixture = tmp_path / "testdata" / "Vulnerable.sol"
    production.parent.mkdir()
    fixture.parent.mkdir()
    production.write_text("contract Vault { function f() external { require(tx.origin == owner); } }", encoding="utf-8")
    foundry_test.write_text(
        "contract VaultTest { function f() external { require(tx.origin == owner); } }",
        encoding="utf-8",
    )
    fixture.write_text("contract Fixture { function f() external { require(tx.origin == owner); } }", encoding="utf-8")

    assert len(scan_path(tmp_path)) == 1
    assert len(scan_path(tmp_path, include_tests=True)) == 3


def test_directory_scan_excludes_benchmarks_but_explicit_scan_includes_them(tmp_path):
    benchmark = tmp_path / "benchmarks" / "Example.sol"
    benchmark.parent.mkdir()
    benchmark.write_text(
        "contract Example { function f() external { require(tx.origin == owner); } }",
        encoding="utf-8",
    )

    assert scan_path(tmp_path) == []
    assert len(scan_path(benchmark.parent)) == 1
    assert len(scan_path(tmp_path, include_tests=True)) == 1


def test_cli_include_tests_scans_benchmark_directories(tmp_path):
    benchmark = tmp_path / "benchmarks" / "Example.sol"
    benchmark.parent.mkdir()
    benchmark.write_text(
        "contract Example { function f() external { require(tx.origin == owner); } }",
        encoding="utf-8",
    )

    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--include-tests"]) == 1


def test_changed_file_discovery_respects_test_exclusion(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    from slyther_analyzer import agent

    production = tmp_path / "contracts" / "Vault.sol"
    fixture = tmp_path / "tests" / "Vault.t.sol"
    production.parent.mkdir()
    fixture.parent.mkdir()
    code = "contract Vault { function f() external { require(tx.origin == owner); } }"
    production.write_text(code, encoding="utf-8")
    fixture.write_text(code, encoding="utf-8")

    def run_git(command, **kwargs):
        stdout = (
            f"{tmp_path}\n"
            if command[1] == "rev-parse"
            else "contracts/Vault.sol\ntests/Vault.t.sol\n"
        )
        return CompletedProcess(command, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(
        agent.subprocess,
        "run",
        run_git,
    )

    assert agent.changed_source_files(tmp_path) == [production]
    assert agent.changed_source_files(tmp_path, include_tests=True) == [
        production,
        fixture,
    ]


def test_scan_fails_explicitly_for_invalid_source_encoding(tmp_path):
    source = tmp_path / "invalid.sol"
    source.write_bytes(b"contract \xff {}")

    with pytest.raises(UnicodeDecodeError):
        scan_path(source)


def test_changed_file_scan_reports_git_errors(tmp_path):
    from slyther_analyzer.agent import scan_agent_target

    with pytest.raises(RuntimeError, match="Unable to determine changed source files"):
        scan_agent_target(tmp_path, changed_only=True)


def test_scan_file_and_directory_public_helpers(tmp_path):
    from slyther_analyzer import scan_directory, scan_file

    contract = tmp_path / "Treasury.sol"
    contract.write_text("require(tx.origin == msg.sender);", encoding="utf-8")

    assert scan_file(contract)
    assert scan_directory(tmp_path)


def test_module_entry_point_runs(capsys):
    import runpy

    try:
        runpy.run_module("slyther_analyzer", run_name="__main__")
    except SystemExit as exc:
        assert exc.code == 2


def test_agent_writes_summary_and_sarif(tmp_path, monkeypatch):
    contract = tmp_path / "Treasury.sol"
    contract.write_text("require(tx.origin == msg.sender);", encoding="utf-8")
    output = tmp_path / "agent.sarif"
    summary = tmp_path / "summary.md"
    github_output = tmp_path / "github-output.txt"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))

    assert main(["agent", str(tmp_path), "--output", str(output), "--fail-on", "none"]) == 0
    assert "Slyther Agent" in summary.read_text(encoding="utf-8")
    assert "findings=1" in github_output.read_text(encoding="utf-8")
    assert json.loads(output.read_text(encoding="utf-8"))["runs"][0]["results"]


def test_mcp_agent_status_and_scan(tmp_path):
    pytest.importorskip("mcp")
    from slyther_analyzer.mcp_server import agent_status, scan_target

    contract = tmp_path / "Treasury.sol"
    contract.write_text("require(tx.origin == msg.sender);", encoding="utf-8")

    status = agent_status()
    result = scan_target(str(contract))

    assert status["name"] == "Slyther Security Agent"
    assert result["findings"][0]["rule_id"] == "SLYTHER-EVM-001"
    assert result["sarif"]["runs"][0]["results"]


def test_audit_log_verifies_target_and_output(tmp_path):
    from slyther_analyzer.cli import main

    target = tmp_path / "Treasury.sol"
    target.write_text("require(tx.origin == msg.sender);", encoding="utf-8")
    output = tmp_path / "results.sarif"
    log_file = tmp_path / "audit.jsonl"

    assert main([
        "scan",
        str(target),
        "--format",
        "sarif",
        "--output",
        str(output),
        "--log-file",
        str(log_file),
    ]) == 1

    record = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert record["verified"] is True
    assert record["status"] == "success"
    assert len(record["target_sha256"]) == 64
    assert len(record["output_sha256"]) == 64
    assert record["findings"] == 1


def test_slyd_verification_fails_when_all_gates_are_skipped(tmp_path, monkeypatch):
    slyd = load_slyd_module()

    monkeypatch.setattr(slyd.shutil, "which", lambda _: None)

    report = slyd.SlytherSlyd().verify_suite(tmp_path / "example.py")

    assert not report.passed
    assert report.analyzer_gate == "skipped"
    assert report.pytest_gate == "skipped"
    assert report.forge_gate == "skipped"
    assert report.metadata["error"] == "No relevant verification gates ran for .py"


def test_slyd_verification_passes_when_a_gate_runs_successfully(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    slyd = load_slyd_module()

    (tmp_path / "tests").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        slyd.shutil,
        "which",
        lambda name: "/usr/bin/pytest" if name == "pytest" else None,
    )
    monkeypatch.setattr(
        slyd.subprocess,
        "run",
        lambda command, **_: CompletedProcess(command, 0, stdout="", stderr=""),
    )

    report = slyd.SlytherSlyd().verify_suite(tmp_path / "example.py")

    assert report.passed
    assert report.pytest_gate == "passed"


def test_slyd_solidity_verification_does_not_count_pytest_alone(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    slyd = load_slyd_module()

    (tmp_path / "tests").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        slyd.shutil,
        "which",
        lambda name: "/usr/bin/pytest" if name == "pytest" else None,
    )
    monkeypatch.setattr(
        slyd.subprocess,
        "run",
        lambda command, **_: CompletedProcess(command, 0, stdout="", stderr=""),
    )

    report = slyd.SlytherSlyd().verify_suite(tmp_path / "example.sol")

    assert not report.passed
    assert report.pytest_gate == "passed"
    assert report.analyzer_gate == "skipped"
    assert report.forge_gate == "skipped"
    assert report.metadata["error"] == "No relevant verification gates ran for .sol"


def test_slyd_remediation_rolls_back_without_relevant_verifier(tmp_path, monkeypatch):
    slyd = load_slyd_module()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(slyd.shutil, "which", lambda _: None)

    target = tmp_path / "Example.sol"
    original = "contract Example { function f() external { target.delegatecall(data); } }\n"
    target.write_text(original, encoding="utf-8")
    analyzer = slyd.SlytherSlyd(
        target_dir=str(tmp_path),
        backup_dir=str(tmp_path / "backups"),
    )

    result = analyzer.remediate_finding(
        {"file": str(target), "signature": "delegatecall"}
    )

    assert result["status"] == "rolled_back"
    assert target.read_text(encoding="utf-8") == original
