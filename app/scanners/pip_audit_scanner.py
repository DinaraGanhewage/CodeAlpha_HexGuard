"""Optional pip-audit Python dependency vulnerability scanner adapter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.scanners.base_scanner import (
    BaseScanner,
    RawDependency,
    ScannerRunResult,
    ScannerStatus,
    locate_executable,
    parse_json_payload,
    probe_cli_version,
)
from app.security.subprocess_guard import run_safe_command


def _parse_pip_audit_payload(
    payload: dict[str, Any], rel_path: str, scanner_name: str
) -> list[RawDependency]:
    dependencies: list[RawDependency] = []
    for dep in payload.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        cves = [str(v.get("id")) for v in vulns if v.get("id")]
        fixed_versions = [
            str(fv) for v in vulns for fv in (v.get("fix_versions") or []) if fv
        ]
        summary = "; ".join(
            str(v.get("description") or "") for v in vulns if v.get("description")
        )
        dependencies.append(
            RawDependency(
                manifest_path=rel_path,
                ecosystem="pypi",
                package_name=str(dep.get("name") or ""),
                installed_version=str(dep.get("version") or "unspecified"),
                fixed_version=fixed_versions[0] if fixed_versions else None,
                is_vulnerable=True,
                is_outdated=bool(fixed_versions),
                severity="High",
                cve_ids=cves,
                advisory_summary=summary[:500] if summary else None,
                scanner_name=scanner_name,
            )
        )
    return dependencies


def _audit_requirements_file(
    exe: str,
    req_file: DiscoveredFile,
    target_dir: Path,
    timeout: int,
    scanner_name: str,
) -> tuple[list[RawDependency], str | None]:
    argv = [
        exe,
        "-r",
        str(req_file.absolute_path),
        "--format",
        "json",
        "--no-deps",
        "--progress-spinner",
        "off",
    ]
    res = run_safe_command(argv, cwd=target_dir, timeout=timeout)
    if res.timed_out:
        return [], f"pip-audit timed out on {req_file.relative_path}."

    payload = parse_json_payload(res.stdout)
    if not isinstance(payload, dict):
        return [], f"pip-audit failed on {req_file.relative_path}: {res.stderr or res.error}"

    return _parse_pip_audit_payload(payload, req_file.relative_path, scanner_name), None


class PipAuditScanner(BaseScanner):
    """Adapter for pip-audit Python CVE checking (requires network advisory access)."""

    name = "pip-audit"
    display_name = "pip-audit"
    engine_type = "dependency"
    is_builtin = False
    requires_network = True
    supported_languages = ("Python Dependencies",)

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("pip-audit", ("--version",))
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=False,
            is_available=ok,
            version=version,
            executable_path=exe_path,
            requires_network=True,
            supported_languages=list(self.supported_languages),
            status_message=message,
        )

    def scan(
        self,
        target_dir: Path,
        files: Sequence[DiscoveredFile],
        options: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ScannerRunResult:
        exe = locate_executable("pip-audit")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="pip-audit CLI is not installed on this system.",
            )

        opts = options or {}
        if not opts.get("enable_network_advisory", False):
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                warnings=[
                    "pip-audit skipped: external PyPI/OSV advisory lookups are disabled in offline privacy mode."
                ],
                error_message="Network advisory lookup disabled.",
            )

        req_files = [
            f
            for f in files
            if not f.is_binary
            and f.filename.lower().startswith("requirements")
            and f.filename.lower().endswith(".txt")
        ]
        if not req_files:
            return ScannerRunResult(scanner_name=self.name, succeeded=True, dependencies=[])

        timeout = int(opts.get("timeout", 60))
        dependencies: list[RawDependency] = []
        warnings: list[str] = []

        for req_file in req_files:
            if cancel_event is not None and cancel_event.is_set():
                warnings.append("pip-audit cancelled.")
                break
            deps, warn = _audit_requirements_file(exe, req_file, target_dir, timeout, self.name)
            dependencies.extend(deps)
            if warn:
                warnings.append(warn)

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            dependencies=dependencies,
            warnings=warnings,
        )
