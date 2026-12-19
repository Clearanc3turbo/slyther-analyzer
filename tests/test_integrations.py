import json

import pytest

from slyther_analyzer.cli import main
from slyther_analyzer.integrations import audit_integrations


def _write_manifest(tmp_path, components):
    manifest = {
        "schema_version": 1,
        "architecture": {"name": "test architecture"},
        "components": components,
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path


def test_integration_audit_scans_components_and_preserves_component_ids(tmp_path):
    first = tmp_path / "rail-a"
    second = tmp_path / "rail-b"
    first.mkdir()
    second.mkdir()
    (first / "Unsafe.sol").write_text(
        "contract A { function check() public view returns (bool) "
        "{ return tx.origin == address(0); } }\n",
        encoding="utf-8",
    )
    (second / "Safe.sol").write_text("contract B {}\n", encoding="utf-8")
    manifest = _write_manifest(
        tmp_path,
        [
            {"id": "rail-a", "name": "Rail A", "path": "rail-a"},
            {"id": "rail-b", "name": "Rail B", "path": "rail-b"},
        ],
    )

    report = audit_integrations(manifest)

    assert [component["component_id"] for component in report["components"]] == [
        "rail-a",
        "rail-b",
    ]
    assert report["finding_count"] == 1
    assert report["components"][0]["findings"][0]["rule_id"] == "SLYTHER-EVM-001"
    assert report["components"][1]["finding_count"] == 0


def test_integrations_cli_writes_json_report_and_returns_findings_status(tmp_path):
    rail = tmp_path / "rail"
    rail.mkdir()
    (rail / "Unsafe.sol").write_text(
        "contract A { function f() public { selfdestruct(payable(msg.sender)); } }\n",
        encoding="utf-8",
    )
    manifest = _write_manifest(
        tmp_path,
        [{"id": "rail", "path": "rail", "runtime": "reference_only"}],
    )
    output = tmp_path / "report.json"

    status = main(
        [
            "integrations",
            str(manifest),
            "--format",
            "json",
            "--output",
            str(output),
        ]
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert status == 1
    assert report["finding_count"] == 1
    assert report["components"][0]["runtime"] == "reference_only"


def test_integration_manifest_rejects_paths_outside_its_directory(tmp_path):
    manifest = _write_manifest(
        tmp_path,
        [{"id": "escape", "path": "../outside"}],
    )

    with pytest.raises(ValueError, match="must stay within"):
        audit_integrations(manifest)


def test_integration_manifest_rejects_duplicate_component_ids(tmp_path):
    rail = tmp_path / "rail"
    rail.mkdir()
    manifest = _write_manifest(
        tmp_path,
        [
            {"id": "duplicate", "path": "rail"},
            {"id": "duplicate", "path": "rail"},
        ],
    )

    with pytest.raises(ValueError, match="duplicate integration component id"):
        audit_integrations(manifest)


def test_integration_scan_paths_exclude_generated_dependencies(tmp_path):
    rail = tmp_path / "rail"
    source = rail / "src"
    dependency = rail / "node_modules" / "third-party"
    source.mkdir(parents=True)
    dependency.mkdir(parents=True)
    (source / "Safe.sol").write_text("contract Safe {}\n", encoding="utf-8")
    (dependency / "Example.sol").write_text(
        "contract Example { function f() public view returns (bool) "
        "{ return tx.origin == address(0); } }\n",
        encoding="utf-8",
    )
    manifest = _write_manifest(
        tmp_path,
        [{"id": "rail", "path": "rail", "scan_paths": ["src"]}],
    )

    report = audit_integrations(manifest)

    assert report["finding_count"] == 0
