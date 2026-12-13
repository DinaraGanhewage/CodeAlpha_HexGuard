"""Centralized scanner adapter registry and live availability diagnostics."""

from __future__ import annotations

import json
from typing import Iterable

from app.extensions import db
from app.models.base import utc_now
from app.models.scanner import ScannerEngine
from app.scanners.bandit_scanner import BanditScanner
from app.scanners.base_scanner import BaseScanner, ScannerStatus
from app.scanners.builtin_sast_scanner import HexGuardBuiltinScanner
from app.scanners.builtin_secrets_scanner import HexGuardSecretsScanner
from app.scanners.checkov_scanner import CheckovScanner
from app.scanners.config_analyzer import HexGuardConfigScanner
from app.scanners.dependency_analyzer import HexGuardSCAScanner
from app.scanners.gitleaks_scanner import GitleaksScanner
from app.scanners.pip_audit_scanner import PipAuditScanner
from app.scanners.semgrep_scanner import SemgrepScanner
from app.scanners.trivy_scanner import TrivyScanner


def get_all_scanners() -> dict[str, BaseScanner]:
    """Instantiate and return all registered built-in and optional external scanners."""
    scanners: list[BaseScanner] = [
        HexGuardBuiltinScanner(),
        HexGuardSecretsScanner(),
        HexGuardSCAScanner(),
        HexGuardConfigScanner(),
        SemgrepScanner(),
        BanditScanner(),
        GitleaksScanner(),
        TrivyScanner(),
        PipAuditScanner(),
        CheckovScanner(),
    ]
    return {scanner.name: scanner for scanner in scanners}


def probe_all_scanners(*, sync_db: bool = True) -> list[ScannerStatus]:
    """Check availability and version for every registered scanner and optionally sync DB."""
    scanners = get_all_scanners()
    statuses: list[ScannerStatus] = []

    for scanner in scanners.values():
        status = scanner.check_availability()
        statuses.append(status)
        if sync_db:
            row = ScannerEngine.query.filter_by(name=status.name).first()
            if row is None:
                row = ScannerEngine(
                    name=status.name,
                    display_name=status.display_name,
                    engine_type=status.engine_type,
                    is_builtin=status.is_builtin,
                )
                db.session.add(row)
            row.display_name = status.display_name
            row.engine_type = status.engine_type
            row.is_builtin = status.is_builtin
            row.is_available = status.is_available
            row.version = status.version
            row.executable_path = status.executable_path
            row.requires_network = status.requires_network
            row.supported_languages_json = json.dumps(status.supported_languages)
            row.status_message = status.status_message
            row.last_checked_at = utc_now()

    if sync_db:
        db.session.commit()
    return statuses


def _resolve_candidates(
    all_scanners: dict[str, BaseScanner],
    requested_names: Iterable[str] | None,
) -> tuple[list[BaseScanner], list[str]]:
    if not requested_names:
        return list(all_scanners.values()), []
    candidates: list[BaseScanner] = []
    warnings: list[str] = []
    for name in requested_names:
        if name in all_scanners:
            candidates.append(all_scanners[name])
        else:
            warnings.append(f"Requested unknown scanner '{name}' ignored.")
    return candidates, warnings


def _is_engine_enabled(
    scanner: BaseScanner,
    *,
    enable_dependency_scan: bool,
    enable_secret_scan: bool,
    enable_config_scan: bool,
) -> bool:
    disabled_types = {
        "dependency": not enable_dependency_scan,
        "secrets": not enable_secret_scan,
        "config": not enable_config_scan,
    }
    return not disabled_types.get(scanner.engine_type, False)


def select_scanners(
    requested_names: Iterable[str] | None = None,
    *,
    enable_dependency_scan: bool = True,
    enable_secret_scan: bool = True,
    enable_config_scan: bool = True,
) -> tuple[list[BaseScanner], list[str]]:
    """Select active scanners to run for a scan, returning (scanners, unavailable_warnings)."""
    all_scanners = get_all_scanners()
    requested_set = set(requested_names) if requested_names else None
    candidates, warnings = _resolve_candidates(all_scanners, requested_names)

    selected: list[BaseScanner] = []
    for scanner in candidates:
        if not _is_engine_enabled(
            scanner,
            enable_dependency_scan=enable_dependency_scan,
            enable_secret_scan=enable_secret_scan,
            enable_config_scan=enable_config_scan,
        ):
            continue

        status = scanner.check_availability()
        if status.is_available:
            selected.append(scanner)
        elif not scanner.is_builtin and requested_set and scanner.name in requested_set:
            warnings.append(
                f"Scanner '{scanner.display_name}' is unavailable: {status.status_message}"
            )

    return selected, warnings
