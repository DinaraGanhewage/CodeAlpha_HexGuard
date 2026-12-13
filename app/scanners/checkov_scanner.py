"""Optional Checkov Infrastructure-as-Code scanner adapter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.scanners.base_scanner import (
    BaseScanner,
    RawFinding,
    ScannerRunResult,
    ScannerStatus,
    locate_executable,
    parse_json_payload,
    probe_cli_version,
)
from app.scanners.external_helpers import build_language_lookup, normalize_severity, to_relative_path
from app.security.subprocess_guard import run_safe_command


class CheckovScanner(BaseScanner):
    """Adapter for Checkov IaC policy scanning."""

    name = "checkov"
    display_name = "Checkov"
    engine_type = "config"
    is_builtin = False
    requires_network = False
    supported_languages = (
        "Dockerfile",
        "Docker Compose",
        "Kubernetes",
        "Terraform",
        "CloudFormation",
        "Helm",
    )

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("checkov", ("--version",))
        return ScannerStatus(
            name=self.name,
            display_name=self.display_name,
            engine_type=self.engine_type,
            is_builtin=False,
            is_available=ok,
            version=version,
            executable_path=exe_path,
            requires_network=False,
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
        exe = locate_executable("checkov")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="Checkov CLI is not installed on this system.",
            )

        if cancel_event is not None and cancel_event.is_set():
            return ScannerRunResult(scanner_name=self.name, succeeded=False, error_message="Cancelled")

        opts = options or {}
        timeout = int(opts.get("timeout", 90))
        argv = [exe, "-d", str(target_dir), "-o", "json", "--quiet", "--compact"]
        res = run_safe_command(argv, cwd=target_dir, timeout=timeout)
        if res.timed_out:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or "Checkov timed out.",
            )

        payload = parse_json_payload(res.stdout)
        if payload is None:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or res.stderr or "Checkov returned invalid JSON output.",
            )

        blocks = payload if isinstance(payload, list) else [payload]
        lang_map = build_language_lookup(list(files))
        findings: list[RawFinding] = []

        for block in blocks:
            if not isinstance(block, dict):
                continue
            results = block.get("results") or {}
            for check in results.get("failed_checks") or []:
                rel = to_relative_path(target_dir, check.get("file_path") or check.get("repo_file_path"))
                line_range = check.get("file_line_range") or [1, 1]
                start_line = int(line_range[0]) if line_range else 1
                end_line = int(line_range[-1]) if line_range else start_line
                guideline = check.get("guideline")

                findings.append(
                    RawFinding(
                        title=str(check.get("check_name") or check.get("check_id") or "IaC Policy Failure"),
                        category="Configuration & IaC",
                        severity=normalize_severity(check.get("severity"), default="Medium"),
                        confidence="High",
                        language=lang_map.get(rel, str(block.get("check_type") or "IaC")),
                        file_path=rel,
                        line_start=start_line,
                        line_end=end_line,
                        cwe_id="CWE-250",
                        scanner_name=self.name,
                        rule_id=str(check.get("check_id") or "CKV_GENERIC"),
                        is_config_issue=True,
                        description=str(check.get("check_name") or ""),
                        references=[str(guideline)] if guideline else [],
                    )
                )

        return ScannerRunResult(scanner_name=self.name, succeeded=True, findings=findings)
