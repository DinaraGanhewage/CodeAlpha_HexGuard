"""Optional Trivy dependency & IaC misconfiguration scanner adapter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.scanners.base_scanner import (
    BaseScanner,
    RawDependency,
    RawFinding,
    ScannerRunResult,
    ScannerStatus,
    locate_executable,
    parse_json_payload,
    probe_cli_version,
)
from app.scanners.external_helpers import build_language_lookup, normalize_severity, to_relative_path
from app.security.subprocess_guard import run_safe_command


def _parse_trivy_vuln(
    vuln: dict[str, Any], target_rel: str, eco: str, scanner_name: str
) -> RawDependency:
    fixed = vuln.get("FixedVersion")
    cve_id = str(vuln.get("VulnerabilityID") or "")
    return RawDependency(
        manifest_path=target_rel,
        ecosystem=eco,
        package_name=str(vuln.get("PkgName") or "unknown"),
        installed_version=str(vuln.get("InstalledVersion") or "unspecified"),
        fixed_version=str(fixed) if fixed else None,
        is_vulnerable=True,
        is_outdated=bool(fixed),
        severity=normalize_severity(vuln.get("Severity")),
        cve_ids=[cve_id] if cve_id else [],
        advisory_summary=str(vuln.get("Title") or vuln.get("Description") or ""),
        scanner_name=scanner_name,
    )


def _parse_trivy_misconfig(
    mis: dict[str, Any],
    target_rel: str,
    fallback_lang: str,
    lang_map: dict[str, str],
    scanner_name: str,
) -> RawFinding:
    meta = mis.get("CauseMetadata") or {}
    start_line = int(meta.get("StartLine") or 1)
    end_line = int(meta.get("EndLine") or start_line)
    return RawFinding(
        title=str(mis.get("Title") or mis.get("ID") or "Configuration Misconfiguration"),
        category="Configuration & IaC",
        severity=normalize_severity(mis.get("Severity")),
        confidence="High",
        language=lang_map.get(target_rel, fallback_lang),
        file_path=target_rel,
        line_start=start_line,
        line_end=end_line,
        cwe_id="CWE-250",
        scanner_name=scanner_name,
        rule_id=str(mis.get("AVDID") or mis.get("ID") or "TRIVY-MISCONFIG"),
        is_config_issue=True,
        description=str(mis.get("Description") or mis.get("Message") or ""),
        recommendation=str(mis.get("Resolution") or ""),
        references=[str(r) for r in (mis.get("References") or []) if isinstance(r, str)],
    )


def _collect_trivy_results(
    payload: dict[str, Any],
    target_dir: Path,
    lang_map: dict[str, str],
    scanner_name: str,
) -> tuple[list[RawFinding], list[RawDependency]]:
    findings: list[RawFinding] = []
    dependencies: list[RawDependency] = []
    for result in payload.get("Results", []):
        target_rel = to_relative_path(target_dir, result.get("Target"))
        eco = str(result.get("Type") or "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            dependencies.append(_parse_trivy_vuln(vuln, target_rel, eco, scanner_name))
        for mis in result.get("Misconfigurations") or []:
            findings.append(_parse_trivy_misconfig(mis, target_rel, eco, lang_map, scanner_name))
    return findings, dependencies


class TrivyScanner(BaseScanner):
    """Adapter for Aqua Trivy filesystem vulnerability and misconfiguration scanning."""

    name = "trivy"
    display_name = "Trivy"
    engine_type = "dependency"
    is_builtin = False
    requires_network = True
    supported_languages = (
        "Dependency Manifests & Lockfiles",
        "Dockerfile",
        "Docker Compose",
        "Kubernetes",
        "Terraform",
        "CloudFormation",
        "Helm",
    )

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("trivy", ("--version",))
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
        exe = locate_executable("trivy")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="Trivy CLI is not installed on this system.",
            )

        if cancel_event is not None and cancel_event.is_set():
            return ScannerRunResult(scanner_name=self.name, succeeded=False, error_message="Cancelled")

        opts = options or {}
        argv = [exe, "fs", "--format", "json", "--quiet", "--scanners", "vuln,misconfig"]
        if not opts.get("enable_network_advisory", False):
            argv.extend(["--skip-db-update", "--offline-scan"])
        argv.append(str(target_dir))

        res = run_safe_command(argv, cwd=target_dir, timeout=int(opts.get("timeout", 90)))
        if res.timed_out:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or "Trivy timed out.",
            )

        payload = parse_json_payload(res.stdout)
        if not isinstance(payload, dict):
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or res.stderr or "Trivy returned invalid JSON output.",
            )

        lang_map = build_language_lookup(list(files))
        findings, dependencies = _collect_trivy_results(payload, target_dir, lang_map, self.name)

        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            dependencies=dependencies,
        )
