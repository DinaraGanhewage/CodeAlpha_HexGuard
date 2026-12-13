"""Incremental single-file analysis and SocketIO event dispatcher for Live Monitor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flask import Flask

from app.analysis.file_detector import DiscoveredFile, inspect_file
from app.analysis.finding_deduplicator import deduplicate_findings
from app.analysis.language_detector import evaluate_file_coverage
from app.analysis.result_normalizer import normalize_findings
from app.extensions import db, socketio
from app.models.base import utc_now
from app.models.finding import Finding
from app.models.project import Project, ProjectFile
from app.models.scan import Scan
from app.scanners.builtin_sast_scanner import HexGuardBuiltinScanner
from app.scanners.builtin_secrets_scanner import HexGuardSecretsScanner
from app.scanners.config_analyzer import HexGuardConfigScanner
from app.scanners.dependency_analyzer import HexGuardSCAScanner
from app.services.notification_service import create_notification
from app.services.project_service import recalculate_project_risk
from app.services.rule_service import get_active_rule_overrides
from app.services.scan_service import prepare_scan_record

_ACTIVE_MONITOR_ENGINES = (
    "hexguard-builtin",
    "hexguard-secrets",
    "hexguard-sca",
    "hexguard-config",
)


def emit_monitor_event(event_name: str, payload: dict[str, Any]) -> None:
    """Safely emit a SocketIO real-time monitoring update."""
    try:
        socketio.emit(event_name, payload)
    except Exception:
        pass


def ensure_watch_scan(project_id: int, watch_dir: Path) -> int:
    """Create or reuse an active watch_incremental Scan record for the session."""
    scan = prepare_scan_record(
        project_id=project_id,
        scan_type="watch_incremental",
        profile="standard",
        target_summary=f"Live Monitor: {watch_dir}",
    )
    scan.status = "running"
    scan.started_at = utc_now()
    db.session.commit()
    return scan.id


def _recompute_scan_counters(scan: Scan) -> dict[str, int]:
    findings = Finding.query.filter_by(scan_id=scan.id).all()
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for item in findings:
        if item.status != "Resolved":
            counts[item.severity] = counts.get(item.severity, 0) + 1
    scan.total_findings = sum(counts.values())
    scan.critical_count = counts["Critical"]
    scan.high_count = counts["High"]
    scan.medium_count = counts["Medium"]
    scan.low_count = counts["Low"]
    scan.info_count = counts["Informational"]
    return counts


def _handle_deleted_file(scan: Scan, rel_path: str) -> dict[str, Any]:
    open_items = Finding.query.filter(
        Finding.scan_id == scan.id,
        Finding.file_path == rel_path,
        Finding.status != "Resolved",
    ).all()
    for f in open_items:
        f.status = "Resolved"
        f.reviewer_notes = "File deleted during Live Monitor."
    counts = _recompute_scan_counters(scan)
    db.session.commit()
    recalculate_project_risk(scan.project_id)
    return {
        "event_type": "deleted",
        "file_path": rel_path,
        "language": "Deleted",
        "findings_count": 0,
        "resolved_count": len(open_items),
        "severity_counts": counts,
        "scanner": "Watchdog",
    }


def _select_incremental_scanners(file_category: str) -> list[Any]:
    scanners: list[Any] = [HexGuardSecretsScanner()]
    if file_category == "source":
        scanners.append(HexGuardBuiltinScanner())
    elif file_category == "config":
        scanners.append(HexGuardConfigScanner())
    elif file_category == "dependency_manifest":
        scanners.append(HexGuardSCAScanner())
    return scanners


def _upsert_project_file(scan: Scan, item: DiscoveredFile, cov: Any) -> None:
    existing = ProjectFile.query.filter_by(scan_id=scan.id, relative_path=item.relative_path).first()
    snapshot = None
    if not item.is_binary and not item.is_oversized and item.size_bytes <= 256 * 1024:
        try:
            snapshot = item.absolute_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            snapshot = None

    if existing is None:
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
                content_snapshot=snapshot,
            )
        )
    else:
        existing.language = cov.language
        existing.coverage_status = cov.coverage_status
        existing.size_bytes = item.size_bytes
        existing.line_count = item.line_count
        existing.sha256 = item.sha256
        existing.content_snapshot = snapshot


def _replace_file_findings(
    scan: Scan,
    watch_root: Path,
    rel_path: str,
    raw_findings: list[Any],
) -> list[Finding]:
    # Remove previous automated findings for this exact file in the live watch scan
    Finding.query.filter_by(
        scan_id=scan.id, file_path=rel_path, provenance="automated"
    ).delete(synchronize_session=False)

    normalized = normalize_findings(raw_findings, watch_root)
    deduped = deduplicate_findings(normalized)
    created: list[Finding] = []
    for raw_f, fp in deduped:
        row = Finding(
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
        db.session.add(row)
        created.append(row)
    return created


def process_incremental_file_event(
    app: Flask,
    *,
    scan_id: int,
    watch_root: Path,
    file_path: Path,
    event_type: str,
) -> dict[str, Any]:
    """Incrementally analyze one created/modified/deleted file inside Flask app context."""
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        if scan is None:
            return {"event_type": event_type, "skipped": True, "reason": "Watch scan not found"}

        try:
            rel_path = file_path.resolve().relative_to(watch_root.resolve()).as_posix()
        except ValueError:
            rel_path = file_path.name

        if event_type == "deleted" or not file_path.exists():
            summary = _handle_deleted_file(scan, rel_path)
            emit_monitor_event("monitor_file_event", summary)
            return summary

        discovered = inspect_file(file_path, watch_root)
        if discovered.is_binary or discovered.is_oversized or discovered.error:
            return {"event_type": event_type, "file_path": rel_path, "skipped": True}

        cov = evaluate_file_coverage(discovered, available_engines=_ACTIVE_MONITOR_ENGINES)
        _upsert_project_file(scan, discovered, cov)

        disabled_rules, sev_overrides, custom_rules = get_active_rule_overrides()
        scan_options = {
            "disabled_rule_ids": disabled_rules,
            "severity_overrides": sev_overrides,
            "custom_rules": custom_rules,
            "enable_custom_rules": True,
        }

        scanners = _select_incremental_scanners(cov.file_category)
        raw_findings: list[Any] = []
        active_names: list[str] = []
        for scanner in scanners:
            active_names.append(scanner.display_name)
            res = scanner.scan(watch_root, [discovered], options=scan_options)
            raw_findings.extend(res.findings)

        created = _replace_file_findings(scan, watch_root, discovered.relative_path, raw_findings)
        scan.files_scanned = ProjectFile.query.filter_by(scan_id=scan.id).count()
        counts = _recompute_scan_counters(scan)

        project = db.session.get(Project, scan.project_id)
        if project is not None:
            project.last_scan_at = utc_now()

        db.session.commit()
        recalculate_project_risk(scan.project_id)

        high_or_secret = [f for f in created if f.severity in {"Critical", "High"} or f.is_secret]
        if high_or_secret:
            create_notification(
                event_type="live_monitor_alert",
                severity=high_or_secret[0].severity,
                title=f"Live Monitor: {len(high_or_secret)} High/Critical Issue(s) in {discovered.relative_path}",
                message=f"Detected {high_or_secret[0].title} on line {high_or_secret[0].line_start}.",
                project_id=scan.project_id,
                scan_id=scan.id,
            )

        summary = {
            "event_type": event_type,
            "file_path": discovered.relative_path,
            "language": cov.language,
            "coverage_status": cov.coverage_status,
            "scanner": ", ".join(active_names),
            "findings_count": len(created),
            "severity_counts": counts,
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "cwe_id": f.cwe_id,
                }
                for f in created
            ],
        }
        emit_monitor_event("monitor_file_event", summary)
        return summary
