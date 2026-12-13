"""Centralized scan execution orchestrator consumed by Web Dashboard, Watchdog, and CLI."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from flask import Flask

from app.analysis.file_detector import DiscoveredFile, discover_files
from app.analysis.finding_deduplicator import deduplicate_findings
from app.analysis.language_detector import evaluate_file_coverage, summarize_project_languages
from app.analysis.result_normalizer import normalize_findings
from app.config import BaseConfig
from app.extensions import db, socketio
from app.models.base import utc_now
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.project import Project, ProjectFile
from app.models.scan import Scan, ScanConfiguration, ScanJob
from app.scanners.base_scanner import RawDependency, RawFinding
from app.scanners.registry import probe_all_scanners, select_scanners
from app.security.ingestion_guard import cleanup_staging_dir
from app.services.audit_service import record_audit_log
from app.services.notification_service import create_notification
from app.services.project_service import recalculate_project_risk
from app.services.rule_service import get_active_rule_overrides

_SNAPSHOT_MAX_BYTES = 256 * 1024

PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "quick": {
        "scanners": ["hexguard-builtin", "hexguard-secrets"],
        "enable_dependency_scan": False,
        "enable_secret_scan": True,
        "enable_config_scan": False,
    },
    "standard": {
        "scanners": [
            "hexguard-builtin",
            "hexguard-secrets",
            "hexguard-sca",
            "hexguard-config",
            "bandit",
        ],
        "enable_dependency_scan": True,
        "enable_secret_scan": True,
        "enable_config_scan": True,
    },
    "deep": {
        "scanners": [
            "hexguard-builtin",
            "hexguard-secrets",
            "hexguard-sca",
            "hexguard-config",
            "semgrep",
            "bandit",
            "gitleaks",
            "trivy",
            "pip-audit",
            "checkov",
        ],
        "enable_dependency_scan": True,
        "enable_secret_scan": True,
        "enable_config_scan": True,
    },
    "changed": {
        "scanners": [
            "hexguard-builtin",
            "hexguard-secrets",
            "hexguard-sca",
            "hexguard-config",
            "bandit",
        ],
        "enable_dependency_scan": True,
        "enable_secret_scan": True,
        "enable_config_scan": True,
    },
    "custom": {
        "scanners": None,
        "enable_dependency_scan": True,
        "enable_secret_scan": True,
        "enable_config_scan": True,
    },
}


class ScanCancelledError(RuntimeError):
    """Raised internally when a user cancels an active scan job."""


class ScanJobManager:
    """Thread-pool manager for background scans with cancellation and startup recovery."""

    def __init__(self, max_workers: int = 4) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="hg-scan")
        self._lock = threading.Lock()
        self._cancel_events: dict[int, threading.Event] = {}

    def submit(
        self,
        app: Flask,
        scan_id: int,
        target_path: Path,
        *,
        cleanup_target: bool = False,
        enable_network_advisory: bool = False,
    ) -> None:
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[scan_id] = cancel_event
        self._executor.submit(
            self._run_in_context,
            app,
            scan_id,
            target_path,
            cleanup_target,
            enable_network_advisory,
            cancel_event,
        )

    def cancel(self, scan_id: int) -> bool:
        with self._lock:
            evt = self._cancel_events.get(scan_id)
            if evt is not None:
                evt.set()
        job = ScanJob.query.filter_by(scan_id=scan_id).first()
        if job is not None:
            job.cancel_requested = True
            db.session.commit()
            return True
        return False

    def _run_in_context(
        self,
        app: Flask,
        scan_id: int,
        target_path: Path,
        cleanup_target: bool,
        enable_network_advisory: bool,
        cancel_event: threading.Event,
    ) -> None:
        with app.app_context():
            try:
                execute_scan(
                    scan_id,
                    target_path,
                    cleanup_target=cleanup_target,
                    enable_network_advisory=enable_network_advisory,
                    cancel_event=cancel_event,
                )
            finally:
                with self._lock:
                    self._cancel_events.pop(scan_id, None)


scan_job_manager = ScanJobManager(max_workers=BaseConfig.MAX_WORKERS)


def recover_interrupted_scans() -> int:
    """Mark leftover queued/running scans from unexpected exits as interrupted."""
    stale = Scan.query.filter(Scan.status.in_(("queued", "running"))).all()
    count = 0
    for scan in stale:
        scan.status = "interrupted"
        scan.error_message = "Scan was interrupted when the application stopped."
        scan.completed_at = utc_now()
        if scan.job:
            scan.job.state = "interrupted"
            scan.job.error_detail = scan.error_message
        count += 1
    if count:
        db.session.commit()
    return count


def _emit_scan_progress(scan: Scan, job: ScanJob) -> None:
    """Broadcast live scan progress over SocketIO if initialized."""
    try:
        socketio.emit(
            "scan_progress",
            {
                "scan_id": scan.id,
                "scan_code": scan.scan_code,
                "status": scan.status,
                "progress_percent": job.progress_percent,
                "current_file": job.current_file,
                "active_scanner": job.active_scanner,
                "files_remaining": job.files_remaining,
            },
        )
    except Exception:
        pass


def _json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return [str(x) for x in data] if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _filter_changed_files(project_id: int, discovered: list[DiscoveredFile]) -> list[DiscoveredFile]:
    """Keep only new or SHA-256 modified files compared to the latest completed scan."""
    prev_scan = (
        Scan.query.filter_by(project_id=project_id, status="completed")
        .order_by(Scan.completed_at.desc(), Scan.id.desc())
        .first()
    )
    if prev_scan is None:
        return discovered
    prev_hashes = {
        pf.relative_path: pf.sha256
        for pf in ProjectFile.query.filter_by(scan_id=prev_scan.id).all()
    }
    return [
        f
        for f in discovered
        if prev_hashes.get(f.relative_path) != f.sha256
    ]


def _check_cancelled(job: ScanJob, cancel_event: threading.Event | None) -> None:
    db.session.refresh(job)
    if job.cancel_requested or (cancel_event is not None and cancel_event.is_set()):
        raise ScanCancelledError("Scan cancelled by user.")


def _discover_target_files(
    scan: Scan, cfg: ScanConfiguration | None, target_path: Path
) -> list[DiscoveredFile]:
    excluded_dirs = BaseConfig.DEFAULT_EXCLUDED_DIRS
    custom_excl_dirs = _json_list(cfg.excluded_dirs_json if cfg else None)
    if custom_excl_dirs:
        excluded_dirs = (*excluded_dirs, *custom_excl_dirs)
    excluded_exts = _json_list(cfg.excluded_extensions_json if cfg else None)

    discovered = discover_files(
        target_path,
        excluded_dirs=excluded_dirs,
        excluded_extensions=excluded_exts,
    )
    scan.files_discovered = len(discovered)
    if scan.profile == "changed":
        return _filter_changed_files(scan.project_id, discovered)
    return discovered


def _select_active_scanners(
    scan: Scan, cfg: ScanConfiguration | None
) -> tuple[list[Any], list[str]]:
    probe_all_scanners(sync_db=True)
    profile_cfg = PROFILE_DEFAULTS.get(scan.profile, PROFILE_DEFAULTS["standard"])
    requested = _json_list(cfg.enabled_scanners_json if cfg else None) or profile_cfg["scanners"]
    enable_dep = cfg.enable_dependency_scan if cfg else profile_cfg["enable_dependency_scan"]
    enable_sec = cfg.enable_secret_scan if cfg else profile_cfg["enable_secret_scan"]
    enable_cfg = cfg.enable_config_scan if cfg else profile_cfg["enable_config_scan"]

    active_scanners, limitations = select_scanners(
        requested,
        enable_dependency_scan=enable_dep,
        enable_secret_scan=enable_sec,
        enable_config_scan=enable_cfg,
    )
    for warn in limitations:
        if "is unavailable:" in warn:
            create_notification(
                event_type="scanner_unavailable",
                severity="Low",
                title="Optional Scanner Unavailable",
                message=warn,
                project_id=scan.project_id,
                scan_id=scan.id,
                commit=False,
            )
    return active_scanners, limitations


def _read_snapshot_text(item: DiscoveredFile) -> str | None:
    if item.is_binary or item.is_oversized or item.size_bytes > _SNAPSHOT_MAX_BYTES:
        return None
    try:
        return item.absolute_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _snapshot_project_files(
    scan: Scan,
    target_files: list[DiscoveredFile],
    active_names: list[str],
) -> dict[str, dict]:
    scanned_count = 0
    unsupported_count = 0
    for item in target_files:
        cov = evaluate_file_coverage(item, available_engines=active_names)
        if cov.coverage_status == "Unsupported":
            unsupported_count += 1
        else:
            scanned_count += 1

        db.session.add(
            ProjectFile(
                project_id=scan.project_id,
                scan_id=scan.id,
                relative_path=item.relative_path,
                filename=item.filename,
                extension=item.extension,
                file_category=cov.file_category,
                language=cov.language,
                coverage_status=cov.coverage_status,
                size_bytes=item.size_bytes,
                line_count=item.line_count,
                sha256=item.sha256,
                is_binary=item.is_binary,
                content_snapshot=_read_snapshot_text(item),
            )
        )

    lang_summary = summarize_project_languages(target_files, available_engines=active_names)
    scan.files_scanned = scanned_count
    scan.files_unsupported = unsupported_count
    scan.languages_json = json.dumps(
        sorted(k for k in lang_summary if k not in {"Binary", "Unsupported"})
    )
    scan.coverage_summary_json = json.dumps(lang_summary)
    scan.scanners_used_json = json.dumps(active_names)
    return lang_summary


def _run_scanner_pipeline(
    scan: Scan,
    job: ScanJob,
    active_scanners: list[Any],
    scan_root: Path,
    target_files: list[DiscoveredFile],
    scan_options: dict[str, Any],
    started: float,
    cancel_event: threading.Event | None,
    limitations: list[str],
) -> tuple[list[RawFinding], list[RawDependency]]:
    all_raw_findings: list[RawFinding] = []
    all_raw_deps: list[RawDependency] = []
    total_scanners = max(1, len(active_scanners))

    for idx, scanner in enumerate(active_scanners, start=1):
        _check_cancelled(job, cancel_event)
        if (time.monotonic() - started) > BaseConfig.SCAN_TIMEOUT_SECONDS:
            limitations.append("Global scan timeout reached before all scanners completed.")
            break

        job.active_scanner = scanner.display_name
        job.current_file = f"Running {scanner.display_name}"
        job.progress_percent = 25 + int((idx / total_scanners) * 55)
        job.last_heartbeat_at = utc_now()
        db.session.commit()
        _emit_scan_progress(scan, job)

        run_res = scanner.scan(
            scan_root,
            target_files,
            options=scan_options,
            cancel_event=cancel_event,
        )
        all_raw_findings.extend(run_res.findings)
        all_raw_deps.extend(run_res.dependencies)
        limitations.extend(run_res.warnings)
        if not run_res.succeeded and run_res.error_message:
            limitations.append(f"{scanner.display_name}: {run_res.error_message}")

    return all_raw_findings, all_raw_deps


def _persist_findings(
    scan: Scan,
    scan_root: Path,
    all_raw_findings: list[RawFinding],
    severity_filter: set[str],
) -> tuple[dict[str, int], int, list[str]]:
    normalized = normalize_findings(all_raw_findings, scan_root)
    if severity_filter:
        normalized = [f for f in normalized if f.severity in severity_filter]

    deduped_pairs = deduplicate_findings(normalized)
    resolved_fps = {
        row[0]
        for row in db.session.query(Finding.fingerprint)
        .filter(Finding.project_id == scan.project_id, Finding.status == "Resolved")
        .all()
    }

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    secret_hits = 0
    reappeared_titles: list[str] = []

    for raw_f, fp in deduped_pairs:
        counts[raw_f.severity] = counts.get(raw_f.severity, 0) + 1
        if raw_f.is_secret:
            secret_hits += 1
        if fp in resolved_fps:
            reappeared_titles.append(f"{raw_f.title} ({raw_f.file_path}:{raw_f.line_start})")

        db.session.add(
            Finding(
                fingerprint=fp,
                project_id=scan.project_id,
                scan_id=scan.id,
                title=raw_f.title[:255],
                category=raw_f.category[:64],
                severity=raw_f.severity,
                confidence=raw_f.confidence,
                language=raw_f.language[:64],
                file_path=raw_f.file_path[:512],
                line_start=raw_f.line_start,
                line_end=raw_f.line_end,
                code_snippet=raw_f.code_snippet,
                context_before=raw_f.context_before,
                context_after=raw_f.context_after,
                cwe_id=raw_f.cwe_id,
                owasp_category=raw_f.owasp_category,
                scanner_name=raw_f.scanner_name[:64],
                rule_id=raw_f.rule_id[:128],
                provenance="automated",
                is_secret=raw_f.is_secret,
                is_config_issue=raw_f.is_config_issue,
                description=raw_f.description,
                impact=raw_f.impact,
                recommendation=raw_f.recommendation,
                secure_code_example=raw_f.secure_code_example,
                references_json=json.dumps(raw_f.references),
                status="New",
            )
        )

    scan.total_findings = len(deduped_pairs)
    scan.critical_count = counts["Critical"]
    scan.high_count = counts["High"]
    scan.medium_count = counts["Medium"]
    scan.low_count = counts["Low"]
    scan.info_count = counts["Informational"]
    return counts, secret_hits, reappeared_titles


def _persist_dependencies(scan: Scan, all_raw_deps: list[RawDependency]) -> int:
    dep_map: dict[tuple[str, str, str, str], RawDependency] = {}
    for dep in all_raw_deps:
        key = (dep.manifest_path, dep.ecosystem, dep.package_name.lower(), dep.installed_version)
        existing_dep = dep_map.get(key)
        if existing_dep is None or (dep.is_vulnerable and not existing_dep.is_vulnerable):
            dep_map[key] = dep

    vuln_deps_count = 0
    for dep in dep_map.values():
        if dep.is_vulnerable:
            vuln_deps_count += 1
        db.session.add(
            Dependency(
                project_id=scan.project_id,
                scan_id=scan.id,
                manifest_path=dep.manifest_path[:512],
                ecosystem=dep.ecosystem[:32],
                package_name=dep.package_name[:200],
                installed_version=dep.installed_version[:64],
                latest_version=dep.latest_version[:64] if dep.latest_version else None,
                fixed_version=dep.fixed_version[:64] if dep.fixed_version else None,
                dependency_scope=dep.dependency_scope,
                is_vulnerable=dep.is_vulnerable,
                is_outdated=dep.is_outdated,
                severity=dep.severity,
                cve_ids_json=json.dumps(dep.cve_ids),
                advisory_summary=dep.advisory_summary,
                license_name=dep.license_name,
                purl=dep.purl,
                scanner_name=dep.scanner_name[:64],
            )
        )
    return vuln_deps_count


def _persist_findings_and_deps(
    scan: Scan,
    scan_root: Path,
    all_raw_findings: list[RawFinding],
    all_raw_deps: list[RawDependency],
    severity_filter: set[str],
) -> tuple[dict[str, int], int, int, list[str]]:
    counts, secret_hits, reappeared_titles = _persist_findings(
        scan, scan_root, all_raw_findings, severity_filter
    )
    vuln_deps_count = _persist_dependencies(scan, all_raw_deps)
    return counts, secret_hits, vuln_deps_count, reappeared_titles


def _notify_scan_outcomes(
    scan: Scan,
    counts: dict[str, int],
    secret_hits: int,
    vuln_deps_count: int,
    reappeared_titles: list[str],
) -> None:
    alerts: list[tuple[bool, str, str, str, str]] = [
        (
            counts["Critical"] > 0,
            "finding_critical",
            "Critical",
            f"{counts['Critical']} Critical Vulnerability Detected",
            f"Scan {scan.scan_code} detected {counts['Critical']} critical finding(s).",
        ),
        (
            counts["High"] > 0,
            "finding_high",
            "High",
            f"{counts['High']} High-Risk Issue Detected",
            f"Scan {scan.scan_code} identified {counts['High']} high-severity finding(s).",
        ),
        (
            secret_hits > 0,
            "secret_detected",
            "Critical",
            f"{secret_hits} Hardcoded Secret Candidate(s) Discovered",
            f"Scan {scan.scan_code} discovered {secret_hits} masked secret exposure(s).",
        ),
        (
            vuln_deps_count > 0,
            "dependency_vulnerable",
            "High",
            f"{vuln_deps_count} Vulnerable Dependency Detected",
            f"Scan {scan.scan_code} identified {vuln_deps_count} dependency package(s) with known CVEs.",
        ),
        (
            bool(reappeared_titles),
            "finding_reappeared",
            "High",
            "Previously Resolved Vulnerability Reappeared",
            f"Resolved issue(s) reappeared in {scan.scan_code}: {', '.join(reappeared_titles[:3])}",
        ),
    ]
    for cond, evt, sev, title, msg in alerts:
        if cond:
            create_notification(
                event_type=evt,
                severity=sev,
                title=title,
                message=msg,
                project_id=scan.project_id,
                scan_id=scan.id,
            )

    create_notification(
        event_type="scan_completed",
        severity="Informational",
        title=f"Scan {scan.scan_code} Completed",
        message=f"Scanned {scan.files_scanned} file(s) with {scan.total_findings} finding(s) in {scan.duration_seconds}s.",
        project_id=scan.project_id,
        scan_id=scan.id,
    )
    record_audit_log(
        action="scan_completed",
        entity_type="scan",
        entity_id=scan.scan_code,
        project_id=scan.project_id,
        summary=f"Completed {scan.scan_code} ({scan.profile}): {scan.total_findings} findings",
    )


def _handle_scan_cancelled(scan_id: int, started: float) -> Scan:
    db.session.rollback()
    scan = db.session.get(Scan, scan_id)
    if scan is not None:
        scan.status = "cancelled"
        scan.duration_seconds = round(time.monotonic() - started, 3)
        scan.completed_at = utc_now()
        if scan.job:
            scan.job.state = "cancelled"
            scan.job.current_file = None
        db.session.commit()
        if scan.job:
            _emit_scan_progress(scan, scan.job)
        record_audit_log(
            action="scan_cancelled",
            entity_type="scan",
            entity_id=scan.scan_code,
            project_id=scan.project_id,
            summary=f"Cancelled scan {scan.scan_code}",
        )
    return scan  # type: ignore[return-value]


def _handle_scan_failed(scan_id: int, started: float, exc: Exception) -> Scan:
    db.session.rollback()
    scan = db.session.get(Scan, scan_id)
    if scan is not None:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.duration_seconds = round(time.monotonic() - started, 3)
        scan.completed_at = utc_now()
        if scan.job:
            scan.job.state = "failed"
            scan.job.error_detail = str(exc)
        db.session.commit()
        create_notification(
            event_type="scan_failed",
            severity="High",
            title=f"Scan {scan.scan_code} Failed",
            message=str(exc),
            project_id=scan.project_id,
            scan_id=scan.id,
        )
        if scan.job:
            _emit_scan_progress(scan, scan.job)
    return scan  # type: ignore[return-value]


def _cleanup_staged_target(target_path: Path) -> None:
    cleanup_target_dir = (
        target_path.parent
        if target_path.name in {"contents", "repo"}
        and target_path.parent.name.startswith(("zip_", "git_"))
        else target_path
    )
    cleanup_staging_dir(cleanup_target_dir)


def execute_scan(
    scan_id: int,
    target_path: Path,
    *,
    cleanup_target: bool = False,
    enable_network_advisory: bool = False,
    cancel_event: threading.Event | None = None,
) -> Scan:
    """Execute full static analysis pipeline for an existing Scan DB record."""
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found")

    job = scan.job or ScanJob(scan_id=scan.id)
    if scan.job is None:
        db.session.add(job)

    started = time.monotonic()
    scan.status = "running"
    scan.started_at = utc_now()
    job.state = "running"
    job.progress_percent = 5
    job.last_heartbeat_at = utc_now()
    db.session.commit()
    _emit_scan_progress(scan, job)

    try:
        cfg: ScanConfiguration | None = scan.configuration
        target_files = _discover_target_files(scan, cfg, target_path)
        _check_cancelled(job, cancel_event)

        active_scanners, limitations = _select_active_scanners(scan, cfg)
        active_names = [s.name for s in active_scanners]
        lang_summary = _snapshot_project_files(scan, target_files, active_names)

        job.progress_percent = 25
        job.files_remaining = len(target_files)
        db.session.commit()
        _emit_scan_progress(scan, job)

        disabled_rules, sev_overrides, custom_rules = get_active_rule_overrides()
        scan_options: dict[str, Any] = {
            "languages": _json_list(cfg.selected_languages_json if cfg else None) or None,
            "categories": _json_list(cfg.vulnerability_categories_json if cfg else None) or None,
            "disabled_rule_ids": disabled_rules,
            "severity_overrides": sev_overrides,
            "custom_rules": custom_rules,
            "enable_custom_rules": cfg.enable_custom_rules if cfg else True,
            "enable_network_advisory": enable_network_advisory,
            "timeout": BaseConfig.TOOL_TIMEOUT_SECONDS,
        }

        scan_root = target_path.parent if target_path.is_file() else target_path
        all_raw_findings, all_raw_deps = _run_scanner_pipeline(
            scan,
            job,
            active_scanners,
            scan_root,
            target_files,
            scan_options,
            started,
            cancel_event,
            limitations,
        )
        _check_cancelled(job, cancel_event)

        severity_filter = set(_json_list(cfg.severity_filter_json if cfg else None))
        counts, secret_hits, vuln_deps_count, reappeared_titles = _persist_findings_and_deps(
            scan, scan_root, all_raw_findings, all_raw_deps, severity_filter
        )

        scan.limitations_json = json.dumps(list(dict.fromkeys(limitations)))
        scan.duration_seconds = round(time.monotonic() - started, 3)
        scan.completed_at = utc_now()
        scan.status = "completed"

        job.state = "completed"
        job.progress_percent = 100
        job.files_remaining = 0
        job.current_file = None
        job.active_scanner = None

        project = db.session.get(Project, scan.project_id)
        if project is not None:
            project.last_scan_at = scan.completed_at
            project.detected_languages_json = json.dumps(lang_summary)

        db.session.commit()
        recalculate_project_risk(scan.project_id)
        _notify_scan_outcomes(scan, counts, secret_hits, vuln_deps_count, reappeared_titles)
        _emit_scan_progress(scan, job)
        return scan

    except ScanCancelledError:
        return _handle_scan_cancelled(scan_id, started)
    except Exception as exc:
        return _handle_scan_failed(scan_id, started, exc)
    finally:
        if cleanup_target:
            _cleanup_staged_target(target_path)
