"""Optional Bandit Python SAST adapter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language
from app.scanners.base_scanner import (
    BaseScanner,
    RawFinding,
    ScannerRunResult,
    ScannerStatus,
    locate_executable,
    parse_json_payload,
    probe_cli_version,
)
from app.scanners.external_helpers import normalize_confidence, normalize_severity, to_relative_path
from app.security.secret_masker import mask_text
from app.security.subprocess_guard import run_safe_command


class BanditScanner(BaseScanner):
    """Adapter for the Bandit Python security analyzer."""

    name = "bandit"
    display_name = "Bandit"
    engine_type = "sast"
    is_builtin = False
    requires_network = False
    supported_languages = ("Python",)

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("bandit", ("--version",))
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
        exe = locate_executable("bandit")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="Bandit CLI is not installed on this system.",
            )

        python_files = [
            str(f.absolute_path)
            for f in files
            if not f.is_binary and not f.is_oversized and detect_file_language(f)[0] == "Python"
        ]
        if not python_files:
            return ScannerRunResult(scanner_name=self.name, succeeded=True, findings=[])

        if cancel_event is not None and cancel_event.is_set():
            return ScannerRunResult(scanner_name=self.name, succeeded=False, error_message="Cancelled")

        opts = options or {}
        timeout = int(opts.get("timeout", 60))

        argv = [exe, "-f", "json", "-q", "-r", str(target_dir)]
        res = run_safe_command(argv, cwd=target_dir, timeout=timeout)
        if res.timed_out:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or "Bandit timed out.",
            )

        # Bandit returns exit code 1 when issues are found, 0 when clean
        payload = parse_json_payload(res.stdout)
        if not isinstance(payload, dict):
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or res.stderr or "Bandit produced invalid JSON output.",
            )

        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            rel = to_relative_path(target_dir, item.get("filename"))
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = f"CWE-{cwe_obj['id']}" if isinstance(cwe_obj, dict) and cwe_obj.get("id") else None
            line_no = int(item.get("line_number") or 1)
            line_range = item.get("line_range") or [line_no]
            end_line = int(max(line_range)) if isinstance(line_range, list) and line_range else line_no
            more_info = item.get("more_info")

            findings.append(
                RawFinding(
                    title=str(item.get("test_name") or item.get("test_id") or "Bandit Security Issue").replace("_", " ").title(),
                    category="Insecure Coding",
                    severity=normalize_severity(item.get("issue_severity")),
                    confidence=normalize_confidence(item.get("issue_confidence")),
                    language="Python",
                    file_path=rel,
                    line_start=line_no,
                    line_end=end_line,
                    code_snippet=mask_text(str(item.get("code") or "")),
                    cwe_id=cwe_id,
                    scanner_name=self.name,
                    rule_id=str(item.get("test_id") or "B000"),
                    description=str(item.get("issue_text") or ""),
                    references=[str(more_info)] if more_info else [],
                )
            )

        warnings = [str(err) for err in payload.get("errors", []) if err]
        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            warnings=warnings,
        )
