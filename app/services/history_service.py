"""Immutable Scan History retrieval and configuration re-run service."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.extensions import db
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.manual_review import ManualReview
from app.models.project import ProjectFile
from app.models.report import Report
from app.models.scan import Scan
from app.services import scan_service


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def resolve_scan(scan_ref: int | str) -> Scan | None:
    """Resolve a scan by numeric ID or SCAN-XXX scan code."""
    raw = str(scan_ref).strip()
    if raw.isdigit():
        return db.session.get(Scan, int(raw))
    return Scan.query.filter_by(scan_code=raw.upper()).first()


def list_scan_history(
    *,
    project_id: int | None = None,
    scan_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    limit: int = 150,
) -> list[Scan]:
    """Query historical scans independently of live disk files."""
    query = Scan.query
    if project_id is not None:
        query = query.filter(Scan.project_id == project_id)
    if scan_type:
        query = query.filter(Scan.scan_type == scan_type)
    if status:
        query = query.filter(Scan.status == status)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            db.or_(
                Scan.scan_code.ilike(term),
                Scan.target_summary.ilike(term),
                Scan.languages_json.ilike(term),
            )
        )
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
            query = query.filter(Scan.created_at >= dt_from)
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            query = query.filter(Scan.created_at <= dt_to)
        except ValueError:
            pass

    return query.order_by(Scan.created_at.desc(), Scan.id.desc()).limit(limit).all()


def get_historical_scan_snapshot(scan_ref: int | str) -> dict[str, Any] | None:
    """Load an immutable snapshot of a historical scan and all stored artifacts."""
    scan = resolve_scan(scan_ref)
    if scan is None:
        return None

    files = (
        ProjectFile.query.filter_by(scan_id=scan.id)
        .order_by(ProjectFile.relative_path.asc())
        .all()
    )
    findings = (
        Finding.query.filter_by(scan_id=scan.id)
        .order_by(Finding.file_path.asc(), Finding.line_start.asc())
        .all()
    )
    dependencies = (
        Dependency.query.filter_by(scan_id=scan.id)
        .order_by(Dependency.is_vulnerable.desc(), Dependency.package_name.asc())
        .all()
    )
    manual_reviews = (
        ManualReview.query.filter_by(scan_id=scan.id)
        .order_by(ManualReview.created_at.desc())
        .all()
    )
    reports = (
        Report.query.filter_by(scan_id=scan.id)
        .order_by(Report.created_at.desc())
        .all()
    )

    cfg = scan.configuration
    return {
        "scan": scan,
        "project": scan.project,
        "configuration": cfg,
        "languages": _safe_json(scan.languages_json, {}),
        "coverage_summary": _safe_json(scan.coverage_summary_json, {}),
        "scanners_used": _safe_json(scan.scanners_used_json, []),
        "limitations": _safe_json(scan.limitations_json, []),
        "files": files,
        "findings": findings,
        "dependencies": dependencies,
        "manual_reviews": manual_reviews,
        "reports": reports,
    }


def rerun_scan_from_history(scan_ref: int | str, *, background: bool = False) -> Scan:
    """Re-execute a historical scan configuration against its stored project location."""
    prior = resolve_scan(scan_ref)
    if prior is None:
        raise ValueError(f"Scan '{scan_ref}' not found.")

    project = prior.project
    loc = project.source_location if project else None
    if not loc:
        raise ValueError(
            "Historical scan originated from ephemeral uploaded files; upload fresh files or choose a directory project to re-run."
        )

    cfg = prior.configuration
    cfg_kwargs: dict[str, Any] = {}
    if cfg is not None:
        cfg_kwargs = {
            "auto_detect_languages": cfg.auto_detect_languages,
            "selected_languages": _safe_json(cfg.selected_languages_json, []),
            "vulnerability_categories": _safe_json(cfg.vulnerability_categories_json, []),
            "severity_filter": _safe_json(cfg.severity_filter_json, []),
            "enabled_scanners": _safe_json(cfg.enabled_scanners_json, []),
            "enable_dependency_scan": cfg.enable_dependency_scan,
            "enable_secret_scan": cfg.enable_secret_scan,
            "enable_config_scan": cfg.enable_config_scan,
            "enable_custom_rules": cfg.enable_custom_rules,
            "excluded_dirs": _safe_json(cfg.excluded_dirs_json, []),
            "excluded_extensions": _safe_json(cfg.excluded_extensions_json, []),
        }

    is_git = loc.startswith(("http://", "https://", "git@", "ssh://"))
    if not is_git and not Path(loc).exists():
        raise ValueError(f"Project target directory no longer exists on disk: {loc}")

    return scan_service.launch_scan(
        project_id=prior.project_id,
        source_type="git" if is_git else "directory",
        target_path=None if is_git else loc,
        git_url=loc if is_git else None,
        profile=prior.profile,
        background=background,
        **cfg_kwargs,
    )
