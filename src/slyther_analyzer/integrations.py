"""Manifest-driven static audit of isolated reference integrations."""

from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from typing import Any

from .scanner import Finding, scan_path


@dataclass(frozen=True)
class ComponentAudit:
    component_id: str
    name: str
    layer: str
    runtime: str
    path: str
    finding_count: int
    findings: list[Finding]


def audit_integrations(
    manifest_path: str | Path,
    *,
    include_tests: bool = True,
) -> dict[str, Any]:
    """Audit each component listed in a reference integration manifest."""
    manifest_file = Path(manifest_path).resolve()
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("integration manifest must use schema_version 1")
    components = manifest.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("integration manifest must list at least one component")

    manifest_root = manifest_file.parent
    seen_ids: set[str] = set()
    audits: list[ComponentAudit] = []
    all_findings: list[Finding] = []

    for component in components:
        if not isinstance(component, dict):
            raise ValueError("each integration component must be an object")
        component_id = component.get("id")
        relative_path = component.get("path")
        if not isinstance(component_id, str) or not component_id.strip():
            raise ValueError("each integration component must have a non-empty id")
        if component_id in seen_ids:
            raise ValueError(f"duplicate integration component id: {component_id}")
        seen_ids.add(component_id)
        if not isinstance(relative_path, str) or not relative_path:
            raise ValueError(f"component {component_id} must have a relative path")

        candidate = Path(relative_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError(f"component {component_id} path must stay within the manifest directory")
        component_path = (manifest_root / candidate).resolve()
        try:
            component_path.relative_to(manifest_root)
        except ValueError as error:
            raise ValueError(
                f"component {component_id} resolves outside the manifest directory"
            ) from error
        if not component_path.is_dir():
            raise ValueError(
                f"component {component_id} directory does not exist: {relative_path}"
            )

        configured_scan_paths = component.get("scan_paths", ["."])
        if (
            not isinstance(configured_scan_paths, list)
            or not configured_scan_paths
            or any(not isinstance(scan_path_name, str) for scan_path_name in configured_scan_paths)
        ):
            raise ValueError(f"component {component_id} scan_paths must be a non-empty list of paths")

        component_scan_paths: list[Path] = []
        for scan_path_name in configured_scan_paths:
            relative_scan_path = Path(scan_path_name)
            if relative_scan_path.is_absolute() or ".." in relative_scan_path.parts:
                raise ValueError(
                    f"component {component_id} scan path must stay within its directory"
                )
            scan_target = (component_path / relative_scan_path).resolve()
            try:
                scan_target.relative_to(component_path)
            except ValueError as error:
                raise ValueError(
                    f"component {component_id} scan path resolves outside its directory"
                ) from error
            if not scan_target.exists() or not (
                scan_target.is_file() or scan_target.is_dir()
            ):
                raise ValueError(
                    f"component {component_id} scan path does not exist: {scan_path_name}"
                )
            component_scan_paths.append(scan_target)

        findings = [
            replace(
                finding,
                path=Path(finding.path).relative_to(manifest_root).as_posix(),
            )
            for scan_target in component_scan_paths
            for finding in scan_path(scan_target, include_tests=include_tests)
        ]
        audit = ComponentAudit(
            component_id=component_id,
            name=str(component.get("name", component_id)),
            layer=str(component.get("layer", "unspecified")),
            runtime=str(component.get("runtime", "reference_only")),
            path=relative_path,
            finding_count=len(findings),
            findings=findings,
        )
        audits.append(audit)
        all_findings.extend(findings)

    architecture = manifest.get("architecture", {})
    if not isinstance(architecture, dict):
        raise ValueError("integration manifest architecture must be an object")
    return {
        "architecture": architecture,
        "components": [
            {
                **asdict(component),
                "findings": [asdict(finding) for finding in component.findings],
            }
            for component in audits
        ],
        "finding_count": len(all_findings),
        "findings": all_findings,
    }
