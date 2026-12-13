"""Base scanner adapter contract and shared CLI probe helpers."""

from __future__ import annotations

import json
import shutil
import sys
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from app.analysis.file_detector import DiscoveredFile
from app.security.subprocess_guard import run_safe_command


@dataclass(slots=True)
class RawFinding:
    """Normalized pre-persistence finding produced by any scanner adapter."""

    title: str
    category: str
    severity: str
    confidence: str
    language: str
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str = ""
    cwe_id: str | None = None
    owasp_category: str | None = None
    scanner_name: str = "hexguard-builtin"
    rule_id: str = "HG-GENERIC-001"
    is_secret: bool = False
    is_config_issue: bool = False
    description: str = ""
    impact: str = ""
    recommendation: str = ""
    secure_code_example: str | None = None
    references: list[str] = field(default_factory=list)
    context_before: str | None = None
    context_after: str | None = None


@dataclass(slots=True)
class RawDependency:
    """Normalized dependency entry produced by SCA scanners or manifest parsers."""

    manifest_path: str
    ecosystem: str
    package_name: str
    installed_version: str
    latest_version: str | None = None
    fixed_version: str | None = None
    dependency_scope: str = "direct"
    is_vulnerable: bool = False
    is_outdated: bool = False
    severity: str = "Informational"
    cve_ids: list[str] = field(default_factory=list)
    advisory_summary: str | None = None
    license_name: str | None = None
    purl: str | None = None
    scanner_name: str = "hexguard-sca"


@dataclass(slots=True)
class ScannerStatus:
    """Runtime availability and version diagnostic for a scanner engine."""

    name: str
    display_name: str
    engine_type: str
    is_builtin: bool
    is_available: bool
    version: str | None
    executable_path: str | None
    requires_network: bool
    supported_languages: list[str]
    status_message: str


@dataclass(slots=True)
class ScannerRunResult:
    """Outcome of executing a scanner adapter against a target."""

    scanner_name: str
    succeeded: bool
    findings: list[RawFinding] = field(default_factory=list)
    dependencies: list[RawDependency] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error_message: str | None = None


def locate_executable(binary_name: str) -> str | None:
    """Locate an external scanner executable on PATH or inside the active Python venv."""
    found = shutil.which(binary_name)
    if found:
        return found
    venv_bin_dir = Path(sys.executable).resolve().parent
    for suffix in (".exe", ".cmd", ".bat", ""):
        candidate = venv_bin_dir / f"{binary_name}{suffix}"
        if candidate.is_file():
            return str(candidate)
    return None


def probe_cli_version(
    binary_name: str,
    version_args: Sequence[str] = ("--version",),
    *,
    timeout: int = 10,
) -> tuple[bool, str | None, str | None, str]:
    """Check whether an external CLI scanner is runnable and parse its version string."""
    exe_path = locate_executable(binary_name)
    if not exe_path:
        return False, None, None, f"{binary_name} executable not found on PATH or in virtualenv."

    res = run_safe_command([exe_path, *version_args], timeout=timeout)
    if not res.ok:
        detail = res.error or res.stderr.strip() or f"Exited with code {res.returncode}"
        return False, None, exe_path, f"{binary_name} probe failed: {detail}"

    combined = (res.stdout or res.stderr or "").strip()
    first_line = combined.splitlines()[0].strip() if combined else "installed"
    return True, first_line[:64], exe_path, f"{binary_name} ready ({first_line[:64]})."


def parse_json_payload(raw_text: str) -> Any | None:
    """Safely parse JSON text emitted by external scanner CLIs."""
    text = (raw_text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Handle leading non-JSON warnings before first '{' or '['
        for opener in ("{", "["):
            idx = text.find(opener)
            if idx != -1:
                try:
                    return json.loads(text[idx:])
                except json.JSONDecodeError:
                    continue
        return None


def extract_line_context(
    lines: Sequence[str],
    line_number: int,
    *,
    radius: int = 3,
) -> tuple[str, str, str]:
    """Extract (snippet_line, context_before, context_after) safely using 1-based line_number."""
    if not lines:
        return "", "", ""
    idx = max(0, min(len(lines) - 1, line_number - 1))
    before_start = max(0, idx - radius)
    after_end = min(len(lines), idx + radius + 1)
    snippet = lines[idx].rstrip("\r\n")
    before = "\n".join(line.rstrip("\r\n") for line in lines[before_start:idx])
    after = "\n".join(line.rstrip("\r\n") for line in lines[idx + 1 : after_end])
    return snippet, before, after


class BaseScanner(ABC):
    """Abstract contract implemented by all built-in and external HexGuard scanners."""

    name: str = "base"
    display_name: str = "Base Scanner"
    engine_type: str = "sast"
    is_builtin: bool = False
    requires_network: bool = False
    supported_languages: tuple[str, ...] = ()

    @abstractmethod
    def check_availability(self) -> ScannerStatus:
        """Probe engine availability, binary path, and version without side effects."""

    @abstractmethod
    def scan(
        self,
        target_dir: Path,
        files: Sequence[DiscoveredFile],
        options: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ScannerRunResult:
        """Execute static analysis on target files and return normalized raw findings."""
