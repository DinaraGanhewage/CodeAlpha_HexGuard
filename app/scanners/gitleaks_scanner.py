"""Optional Gitleaks external secrets scanner adapter."""

from __future__ import annotations

import tempfile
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
from app.scanners.external_helpers import build_language_lookup, to_relative_path
from app.security.secret_masker import mask_secret_value, mask_text
from app.security.subprocess_guard import run_safe_command


class GitleaksScanner(BaseScanner):
    """Adapter for Gitleaks secret detection CLI."""

    name = "gitleaks"
    display_name = "Gitleaks"
    engine_type = "secrets"
    is_builtin = False
    requires_network = False
    supported_languages = ("All Text & Config Files",)

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("gitleaks", ("version",))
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
        exe = locate_executable("gitleaks")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="Gitleaks CLI is not installed on this system.",
            )

        if cancel_event is not None and cancel_event.is_set():
            return ScannerRunResult(scanner_name=self.name, succeeded=False, error_message="Cancelled")

        opts = options or {}
        timeout = int(opts.get("timeout", 60))

        with tempfile.TemporaryDirectory(prefix="hg_gitleaks_") as tmp_dir:
            report_path = Path(tmp_dir) / "gitleaks.json"
            argv = [
                exe,
                "detect",
                "--no-git",
                "--source",
                str(target_dir),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--redact",
            ]
            res = run_safe_command(argv, cwd=target_dir, timeout=timeout)
            if res.timed_out:
                return ScannerRunResult(
                    scanner_name=self.name,
                    succeeded=False,
                    error_message=res.error or "Gitleaks timed out.",
                )

            if not report_path.is_file():
                # Exit code 0 with no report file can occur when clean
                if res.returncode == 0:
                    return ScannerRunResult(scanner_name=self.name, succeeded=True, findings=[])
                return ScannerRunResult(
                    scanner_name=self.name,
                    succeeded=False,
                    error_message=res.error or res.stderr or "Gitleaks failed to emit report.",
                )

            raw_json = report_path.read_text(encoding="utf-8", errors="replace")
            payload = parse_json_payload(raw_json)
            if payload is None:
                return ScannerRunResult(scanner_name=self.name, succeeded=True, findings=[])
            if not isinstance(payload, list):
                return ScannerRunResult(
                    scanner_name=self.name,
                    succeeded=False,
                    error_message="Gitleaks returned unexpected JSON format.",
                )

            lang_map = build_language_lookup(list(files))
            findings: list[RawFinding] = []
            for item in payload:
                rel = to_relative_path(target_dir, item.get("File"))
                line_no = int(item.get("StartLine") or 1)
                end_line = int(item.get("EndLine") or line_no)
                raw_secret = str(item.get("Secret") or "")
                masked_val = mask_secret_value(raw_secret)
                snippet = mask_text(str(item.get("Match") or ""))
                if raw_secret and raw_secret in snippet:
                    snippet = snippet.replace(raw_secret, masked_val)

                findings.append(
                    RawFinding(
                        title=f"Hardcoded Secret Detected: {item.get('Description') or item.get('RuleID')}",
                        category="Secrets",
                        severity="High",
                        confidence="High",
                        language=lang_map.get(rel, "Unknown"),
                        file_path=rel,
                        line_start=line_no,
                        line_end=end_line,
                        code_snippet=snippet,
                        cwe_id="CWE-798",
                        scanner_name=self.name,
                        rule_id=str(item.get("RuleID") or "gitleaks-secret"),
                        is_secret=True,
                        description=f"Potential exposed secret ({item.get('Description') or 'credential'}) detected; masked value: {masked_val}.",
                    )
                )

            return ScannerRunResult(scanner_name=self.name, succeeded=True, findings=findings)
