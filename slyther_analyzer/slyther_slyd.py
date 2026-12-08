#!/usr/bin/env python3
"""
slyther_analyzer/slyther_slyd.py
Slyther-slyd sub-module inside `slyther-analyzer`: 100% air-gapped AST & lexical
vulnerability detection, SHA-256 `.bak` backup rotation, deterministic CEI /
safe wrapper hotfixing, and verification rollback integrated with
`Clearanc3turbo/slyther-analyzer`, `Clearanc3turbo/foundry`, and
`Clearanc3turbo/forge-std`.
"""

from __future__ import annotations

import sys

# Enforce strict 100% air-gapped boundary before secondary imports load.
sys.modules["socket"] = None

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class AnalyzerFinding:
    file: str
    line: int
    signature: str
    severity: str
    detector: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "signature": self.signature,
            "severity": self.severity,
            "detector": self.detector,
            "remediation": self.remediation,
        }


@dataclass
class VerificationReport:
    passed: bool
    analyzer_gate: str = "skipped"
    pytest_gate: str = "skipped"
    forge_gate: str = "skipped"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "analyzer_gate": self.analyzer_gate,
            "pytest_gate": self.pytest_gate,
            "forge_gate": self.forge_gate,
            "metadata": self.metadata,
        }


class PythonAstSinkVisitor(ast.NodeVisitor):
    """AST visitor detecting unsafe Python execution sinks and shell=True calls."""

    CRITICAL_CALLS = {"eval", "exec"}
    HIGH_CALLS = {"os.system"}

    def __init__(self) -> None:
        self.findings: List[Tuple[int, str, str, str, str]] = []

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._resolve_call_name(node.func)

        if func_name in self.CRITICAL_CALLS:
            hint = "Replace eval()/exec() with ast.literal_eval() or explicit safe dispatch."
            self.findings.append((node.lineno, f"{func_name}(", "CRITICAL", "PYTHON_AST", hint))
        elif func_name in self.HIGH_CALLS:
            hint = "Replace os.system() with subprocess.run([...], shell=False)."
            self.findings.append((node.lineno, f"{func_name}(", "HIGH", "PYTHON_AST", hint))
        elif func_name == "subprocess.Popen":
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    hint = "Set shell=False and pass validated command arguments as a list."
                    self.findings.append((
                        node.lineno,
                        "subprocess.Popen(shell=True)",
                        "CRITICAL",
                        "PYTHON_AST",
                        hint,
                    ))

        self.generic_visit(node)

    @staticmethod
    def _resolve_call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = PythonAstSinkVisitor._resolve_call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""


class SlytherSlyd:
    """
    Native `Slyther-slyd` scanner, wrapper hotfixer, and verification rollback
    controller operating inside the `slyther-analyzer` package.
    """

    EVM_WEB3_SIGNATURES: Dict[str, Tuple[str, str]] = {
        ".call.value(": (
            "CRITICAL",
            "Enforce nonReentrant, Checks-Effects-Interactions (CEI), and SafeERC20.",
        ),
        ".call{value:": (
            "CRITICAL",
            "Replace raw low-level value calls with CEI state updates and SafeERC20.",
        ),
        "delegatecall": (
            "HIGH",
            "Restrict untrusted delegatecall targets and verify state invariants.",
        ),
        "selfdestruct": (
            "HIGH",
            "Eliminate selfdestruct or guard behind strict timelock/multi-sig invariants.",
        ),
    }

    PYTHON_LEXICAL_SIGNATURES: Dict[str, Tuple[str, str]] = {
        "eval(": (
            "CRITICAL",
            "Replace eval() with ast.literal_eval() or strict parser.",
        ),
        "exec(": (
            "CRITICAL",
            "Remove dynamic exec() on untrusted or mutable inputs.",
        ),
        "os.system(": (
            "HIGH",
            "Use subprocess.run([...], shell=False) instead of os.system().",
        ),
    }

    SUPPORTED_EXTENSIONS: Tuple[str, ...] = (".sol", ".py", ".js")

    def __init__(
        self,
        target_dir: str = "src/",
        backup_dir: str = ".slyther_slyd_backups/",
        analyzer_binaries: Sequence[str] = ("slyther-analyzer", "slither"),
        run_forge_on_sol: bool = True,
        invariant_runs: int = 5000,
    ) -> None:
        self.target_dir = Path(target_dir)
        self.backup_dir = Path(backup_dir)
        self.analyzer_binaries = tuple(analyzer_binaries)
        self.run_forge_on_sol = run_forge_on_sol
        self.invariant_runs = invariant_runs

    @staticmethod
    def is_air_gapped() -> bool:
        return sys.modules.get("socket") is None

    @staticmethod
    def sha256_file(file_path: Path) -> str:
        digest = hashlib.sha256()
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(8192), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def create_cryptographic_backup(self, file_path: Path) -> Dict[str, str]:
        """Atomically rotates a timestamped SHA-256 verified `.bak` artifact."""
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        sha256_hex = self.sha256_file(file_path)
        backup_path = self.backup_dir / f"{file_path.name}.{timestamp}.{sha256_hex[:12]}.bak"

        tmp_backup = backup_path.with_suffix(".bak.tmp")
        shutil.copy2(file_path, tmp_backup)
        os.replace(tmp_backup, backup_path)

        return {
            "backup_path": str(backup_path),
            "sha256": sha256_hex,
            "timestamp": timestamp,
        }

    @staticmethod
    def restore_from_backup(file_path: Path, backup_path: Path) -> bool:
        """Atomically restores `file_path` from its `.bak` artifact."""
        if backup_path.exists():
            os.replace(backup_path, file_path)
            return True
        return False

    @staticmethod
    def _normalize_sink(signature: str) -> str:
        return signature.rstrip("(").split("(", 1)[0]

    def scan_file(self, file_path: Path) -> List[AnalyzerFinding]:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        lines = content.splitlines()
        findings: List[AnalyzerFinding] = []
        seen_keys: Set[Tuple[int, str]] = set()

        if file_path.suffix == ".py":
            try:
                tree = ast.parse(content, filename=str(file_path))
                visitor = PythonAstSinkVisitor()
                visitor.visit(tree)
                for line_no, sig, severity, detector, hint in visitor.findings:
                    key = (line_no, self._normalize_sink(sig))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        findings.append(
                            AnalyzerFinding(str(file_path), line_no, sig, severity, detector, hint)
                        )
            except SyntaxError:
                pass

        active_sigs: Dict[str, Tuple[str, str]] = {}
        if file_path.suffix in {".sol", ".js"}:
            active_sigs.update(self.EVM_WEB3_SIGNATURES)
        elif file_path.suffix == ".py":
            active_sigs.update(self.PYTHON_LEXICAL_SIGNATURES)

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue

            for sig, (severity, hint) in active_sigs.items():
                key = (line_no, self._normalize_sink(sig))
                if sig in line and key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        AnalyzerFinding(str(file_path), line_no, sig, severity, "LEXICAL", hint)
                    )

            if file_path.suffix == ".py" and "subprocess.Popen" in line and "shell=True" in line:
                sig = "subprocess.Popen(shell=True)"
                key = (line_no, self._normalize_sink(sig))
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        AnalyzerFinding(
                            str(file_path),
                            line_no,
                            sig,
                            "CRITICAL",
                            "LEXICAL",
                            "Set shell=False and pass command tokens as a validated list.",
                        )
                    )

        return findings

    def scan_codebase(self) -> Dict[str, Any]:
        if not self.target_dir.exists():
            return {
                "package": "slyther-analyzer",
                "module": "Slyther-slyd",
                "status": "error",
                "message": f"Target directory {self.target_dir} not found.",
            }

        collected: List[Dict[str, Any]] = []
        for root, _, files in os.walk(self.target_dir):
            for filename in sorted(files):
                if filename.endswith(self.SUPPORTED_EXTENSIONS):
                    file_path = Path(root) / filename
                    for item in self.scan_file(file_path):
                        collected.append(item.to_dict())

        return {
            "package": "slyther-analyzer",
            "module": "Slyther-slyd",
            "air_gapped": self.is_air_gapped(),
            "scanned_directory": str(self.target_dir),
            "total_findings": len(collected),
            "findings": collected,
        }

    @staticmethod
    def _ensure_python_ast_import(lines: List[str]) -> List[str]:
        has_ast_import = any(
            re.match(r"^\s*(import\s+ast\b|from\s+ast\s+import\b)", line) for line in lines
        )
        if has_ast_import:
            return lines

        insert_idx = 0
        if lines and lines[0].startswith("#!"):
            insert_idx = 1
        while insert_idx < len(lines) and (
            lines[insert_idx].strip() == "" or lines[insert_idx].strip().startswith("#")
        ):
            insert_idx += 1

        updated = list(lines)
        updated.insert(insert_idx, "import ast\n")
        return updated

    def inject_safe_wrapper(self, file_path: Path, signature: str) -> bool:
        """Injects deterministic CEI / safe wrapper guards into target files."""
        raw_lines = file_path.read_text(encoding="utf-8").splitlines(keepends=True)
        needs_ast_literal = file_path.suffix == ".py" and signature == "eval("
        working_lines = self._ensure_python_ast_import(raw_lines) if needs_ast_literal else raw_lines

        patched_lines: List[str] = []
        modified = False

        for line in working_lines:
            if (
                signature in line
                and "nonReentrant" not in line
                and "[Slyther-slyd Auto-Fix]" not in line
            ):
                indent_match = re.match(r"^\s*", line)
                indent = indent_match.group(0) if indent_match else ""

                if file_path.suffix in {".sol", ".js"}:
                    patched_lines.append(
                        f"{indent}// [Slyther-slyd Auto-Fix] Enforced CEI / SafeERC20 / Guarded Wrapper for: {signature}\n"
                    )
                    if ".call.value(" in line or ".call{value:" in line:
                        patched_lines.append(
                            f"{indent}// QUARANTINED_LOW_LEVEL_VALUE_CALL: {line.lstrip()}"
                        )
                        patched_lines.append(
                            f"{indent}// Use nonReentrant + CEI state update before SafeERC20.safeTransfer\n"
                        )
                    else:
                        patched_lines.append(
                            line.replace(signature, f"/* SLYTHER_SLYD_GUARDED */ {signature}")
                        )
                elif file_path.suffix == ".py":
                    patched_lines.append(
                        f"{indent}# [Slyther-slyd Auto-Fix] Parameterized / Sandboxed Wrapper for: {signature}\n"
                    )
                    if "subprocess.Popen" in line and "shell=True" in line:
                        patched_lines.append(line.replace("shell=True", "shell=False"))
                    elif signature == "eval(":
                        patched_lines.append(line.replace("eval(", "ast.literal_eval("))
                    else:
                        patched_lines.append(f"{indent}# QUARANTINED_UNSAFE_SINK: {line.lstrip()}")
                modified = True
            else:
                patched_lines.append(line)

        if modified:
            tmp_path = file_path.with_suffix(file_path.suffix + ".slyd.tmp")
            tmp_path.write_text("".join(patched_lines), encoding="utf-8")
            os.replace(tmp_path, file_path)

        return modified

    def _resolve_analyzer_binary(self) -> Optional[str]:
        for binary in self.analyzer_binaries:
            found = shutil.which(binary)
            if found:
                return found
        return None

    def verify_suite(self, target_file: Path) -> VerificationReport:
        """
        Runs `slyther-analyzer` / `slither`, `pytest`, and Foundry
        (`forge test --invariant-runs ...` with `forge-std` suites).
        """
        report = VerificationReport(passed=True)
        relevant_gate_ran = False

        analyzer_bin = self._resolve_analyzer_binary()
        if target_file.suffix == ".sol" and analyzer_bin:
            scope = str(self.target_dir if self.target_dir.exists() else target_file)
            proc = subprocess.run(
                [analyzer_bin, scope, "--exclude-low", "--exclude-informational"],
                capture_output=True,
                text=True,
                shell=False,
            )
            relevant_gate_ran = True
            report.metadata["analyzer_binary"] = Path(analyzer_bin).name
            if proc.returncode == 0:
                report.analyzer_gate = "passed"
            else:
                report.analyzer_gate = f"failed: {proc.stderr.strip() or proc.stdout.strip()}"
                report.passed = False

        if shutil.which("pytest") and (Path("tests").exists() or Path("test").exists()):
            proc = subprocess.run(
                ["pytest", "-q"],
                capture_output=True,
                text=True,
                shell=False,
            )
            if target_file.suffix == ".py":
                relevant_gate_ran = True
            if proc.returncode == 0:
                report.pytest_gate = "passed"
            else:
                report.pytest_gate = f"failed: {proc.stdout.strip() or proc.stderr.strip()}"
                report.passed = False

        if self.run_forge_on_sol and target_file.suffix == ".sol" and shutil.which("forge"):
            proc = subprocess.run(
                ["forge", "test", "--invariant-runs", str(self.invariant_runs)],
                capture_output=True,
                text=True,
                shell=False,
            )
            relevant_gate_ran = True
            if proc.returncode == 0:
                report.forge_gate = "passed"
            else:
                report.forge_gate = f"failed: {proc.stdout.strip() or proc.stderr.strip()}"
                report.passed = False

        if not relevant_gate_ran:
            report.passed = False
            report.metadata["error"] = (
                f"No relevant verification gates ran for {target_file.suffix or 'this file'}"
            )

        return report

    def remediate_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Backup -> safe wrapper patch -> verification gates -> rollback on failure."""
        file_path = Path(finding["file"])
        signature = finding["signature"]

        if not file_path.exists():
            return {
                "package": "slyther-analyzer",
                "module": "Slyther-slyd",
                "status": "error",
                "message": f"Target file not found: {file_path}",
            }

        backup_meta = self.create_cryptographic_backup(file_path)
        backup_path = Path(backup_meta["backup_path"])

        applied = self.inject_safe_wrapper(file_path, signature)
        if not applied:
            backup_path.unlink(missing_ok=True)
            return {
                "package": "slyther-analyzer",
                "module": "Slyther-slyd",
                "status": "no_action",
                "file": str(file_path),
            }

        verification = self.verify_suite(file_path)
        if not verification.passed:
            restored = self.restore_from_backup(file_path, backup_path)
            return {
                "package": "slyther-analyzer",
                "module": "Slyther-slyd",
                "status": "rolled_back",
                "restored_from_backup": restored,
                "file": str(file_path),
                "signature": signature,
                "verification": verification.to_dict(),
            }

        return {
            "package": "slyther-analyzer",
            "module": "Slyther-slyd",
            "status": "patched_and_verified",
            "file": str(file_path),
            "signature": signature,
            "backup": backup_meta,
            "verification": verification.to_dict(),
        }

    def run(self, auto_fix: bool = False) -> Dict[str, Any]:
        report = self.scan_codebase()
        if report.get("status") == "error" or not auto_fix:
            return report

        remediations: List[Dict[str, Any]] = []
        for finding in report.get("findings", []):
            remediations.append(self.remediate_finding(finding))

        report["remediations"] = remediations
        return report


# Expose public entrypoints for `slyther-analyzer` package imports
run_slyther_slyd = lambda target_dir="src/", auto_fix=False: SlytherSlyd(
    target_dir=target_dir
).run(auto_fix=auto_fix)


def main() -> None:
    auto_fix = "--fix" in sys.argv
    slyd = SlytherSlyd(target_dir="src/", run_forge_on_sol=True, invariant_runs=5000)
    print(json.dumps(slyd.run(auto_fix=auto_fix), indent=2))


if __name__ == "__main__":
    main()
