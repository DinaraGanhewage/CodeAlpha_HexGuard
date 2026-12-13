"""Optional Semgrep multi-language SAST adapter."""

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
from app.scanners.external_helpers import (
    build_language_lookup,
    normalize_confidence,
    normalize_severity,
    to_relative_path,
)
from app.security.secret_masker import mask_text
from app.security.subprocess_guard import run_safe_command


def _first_metadata_str(value: Any) -> str | None:
    if isinstance(value, list):
        return str(value[0]) if value else None
    if isinstance(value, str) and value.strip():
        return value
    return None


def _parse_semgrep_result(
    item: dict[str, Any], target_dir: Path, lang_map: dict[str, str], scanner_name: str
) -> RawFinding:
    rel = to_relative_path(target_dir, item.get("path"))
    extra = item.get("extra", {}) or {}
    metadata = extra.get("metadata", {}) or {}
    start_line = int((item.get("start") or {}).get("line", 1))
    end_line = int((item.get("end") or {}).get("line", start_line))
    rule_id = str(item.get("check_id") or "semgrep.rule")

    return RawFinding(
        title=rule_id.split(".")[-1].replace("-", " ").title(),
        category=str(metadata.get("category") or "SAST").title(),
        severity=normalize_severity(extra.get("severity")),
        confidence=normalize_confidence(metadata.get("confidence")),
        language=lang_map.get(rel, "Unknown"),
        file_path=rel,
        line_start=start_line,
        line_end=end_line,
        code_snippet=mask_text(str(extra.get("lines") or "")),
        cwe_id=_first_metadata_str(metadata.get("cwe")),
        owasp_category=_first_metadata_str(metadata.get("owasp")),
        scanner_name=scanner_name,
        rule_id=rule_id,
        description=str(extra.get("message") or ""),
        recommendation=str(metadata.get("fix") or ""),
        references=[str(r) for r in (metadata.get("references") or []) if isinstance(r, str)],
    )


class SemgrepScanner(BaseScanner):
    """Adapter for the external Semgrep SAST CLI."""

    name = "semgrep"
    display_name = "Semgrep"
    engine_type = "sast"
    is_builtin = False
    requires_network = False
    supported_languages = (
        "Python",
        "JavaScript",
        "TypeScript",
        "JSX",
        "TSX",
        "Java",
        "C",
        "C++",
        "C#",
        "Go",
        "Rust",
        "Ruby",
        "PHP",
        "Kotlin",
        "Scala",
        "Swift",
        "Solidity",
        "YAML",
        "JSON",
        "Dockerfile",
        "Terraform",
    )

    def check_availability(self) -> ScannerStatus:
        ok, version, exe_path, message = probe_cli_version("semgrep", ("--version",))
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
        exe = locate_executable("semgrep")
        if not exe:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message="Semgrep CLI is not installed on this system.",
            )

        if cancel_event is not None and cancel_event.is_set():
            return ScannerRunResult(scanner_name=self.name, succeeded=False, error_message="Cancelled")

        opts = options or {}
        argv = [
            exe,
            "scan",
            "--config",
            str(opts.get("semgrep_config") or "auto"),
            "--json",
            "--quiet",
            "--metrics=off",
            str(target_dir),
        ]
        res = run_safe_command(argv, cwd=target_dir, timeout=int(opts.get("timeout", 60)))
        if res.timed_out:
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or "Semgrep timed out.",
            )

        payload = parse_json_payload(res.stdout)
        if not isinstance(payload, dict):
            return ScannerRunResult(
                scanner_name=self.name,
                succeeded=False,
                error_message=res.error or res.stderr or "Semgrep returned invalid JSON output.",
            )

        lang_map = build_language_lookup(list(files))
        findings = [
            _parse_semgrep_result(item, target_dir, lang_map, self.name)
            for item in payload.get("results", [])
        ]
        warnings = [str(err.get("message", err)) for err in payload.get("errors", []) if err]
        return ScannerRunResult(
            scanner_name=self.name,
            succeeded=True,
            findings=findings,
            warnings=warnings,
        )
