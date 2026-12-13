"""Findings query, status lifecycle, and live Dashboard analytics service."""

from __future__ import annotations

from collections import Counter
import json

from sqlalchemy import func

from app.extensions import db
from app.models.audit import AuditLog
from app.models.finding import Finding, FindingStatusHistory
from app.models.notification import Notification
from app.models.project import Project, ProjectFile
from app.models.scan import Scan
from app.services.audit_service import record_audit_log
from app.services.project_service import recalculate_project_risk

_STATUS_RESOLVED = "Resolved"
_STATUS_ACCEPTED_RISK = "Accepted Risk"
_STATUS_FALSE_POSITIVE = "False Positive"

VALID_FINDING_STATUSES = (
    "New",
    "Open",
    "In Progress",
    _STATUS_RESOLVED,
    _STATUS_ACCEPTED_RISK,
    _STATUS_FALSE_POSITIVE,
)
_SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
_RESOLVED_STATUSES = {_STATUS_RESOLVED, _STATUS_FALSE_POSITIVE, _STATUS_ACCEPTED_RISK}


def list_findings(
    *,
    project_id: int | None = None,
    scan_id: int | None = None,
    severity: str | None = None,
    language: str | None = None,
    category: str | None = None,
    status: str | None = None,
    provenance: str | None = None,
    is_secret: bool | None = None,
    is_config_issue: bool | None = None,
    search: str | None = None,
    sort_by: str = "severity",
    page: int = 1,
    per_page: int = 25,
) -> dict:
    """Query findings with multi-facet filtering, sorting, and pagination."""
    query = Finding.query

    if project_id is not None:
        query = query.filter(Finding.project_id == project_id)
    if scan_id is not None:
        query = query.filter(Finding.scan_id == scan_id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if language:
        query = query.filter(Finding.language == language)
    if category:
        query = query.filter(Finding.category == category)
    if status:
        query = query.filter(Finding.status == status)
    if provenance:
        query = query.filter(Finding.provenance == provenance)
    if is_secret is not None:
        query = query.filter(Finding.is_secret.is_(is_secret))
    if is_config_issue is not None:
        query = query.filter(Finding.is_config_issue.is_(is_config_issue))
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            db.or_(
                Finding.title.ilike(term),
                Finding.file_path.ilike(term),
                Finding.rule_id.ilike(term),
                Finding.cwe_id.ilike(term),
                Finding.description.ilike(term),
            )
        )

    all_matching = query.order_by(Finding.detected_at.desc(), Finding.id.desc()).all()

    if sort_by == "severity":
        all_matching.sort(
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 0), f.detected_at.timestamp() if f.detected_at else 0),
            reverse=True,
        )
    elif sort_by == "file":
        all_matching.sort(key=lambda f: (f.file_path.lower(), f.line_start))
    elif sort_by == "status":
        all_matching.sort(key=lambda f: f.status)

    total = len(all_matching)
    per_page = max(1, min(100, int(per_page)))
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(total_pages, int(page)))
    start = (page - 1) * per_page
    items = all_matching[start : start + per_page]

    return {
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
    }


def get_finding_detail(finding_id: int) -> Finding | None:
    """Return a finding with its status history loaded."""
    return db.session.get(Finding, finding_id)


def update_finding_status(
    finding_id: int,
    new_status: str,
    *,
    actor: str = "reviewer",
    reason: str | None = None,
    note: str | None = None,
    assigned_to_id: int | None = None,
) -> Finding | None:
    """Transition finding status, record status history, audit log, and recalculate project risk."""
    if new_status not in VALID_FINDING_STATUSES:
        raise ValueError(f"Invalid status '{new_status}'. Must be one of {VALID_FINDING_STATUSES}.")

    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return None

    old_status = finding.status
    finding.status = new_status
    if reason is not None:
        finding.suppression_reason = reason.strip() or None
    if note is not None:
        finding.reviewer_notes = note.strip() or None
    if assigned_to_id is not None:
        finding.assigned_to_id = assigned_to_id

    db.session.add(
        FindingStatusHistory(
            finding_id=finding.id,
            from_status=old_status,
            to_status=new_status,
            changed_by=actor,
            reason=reason.strip() if reason else None,
            note=note.strip() if note else None,
        )
    )
    db.session.commit()

    recalculate_project_risk(finding.project_id)
    record_audit_log(
        action="finding_status_changed",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        actor=actor,
        summary=f"Changed finding #{finding.id} status from '{old_status}' to '{new_status}'",
        details={"rule_id": finding.rule_id, "file_path": finding.file_path},
    )
    return finding


def get_dashboard_metrics(project_id: int | None = None) -> dict:
    """Aggregate live DB metrics for all 11 KPI cards, 7 charts, and recent activity feeds."""
    proj_q = Project.query
    scan_q = Scan.query
    finding_q = Finding.query
    file_q = ProjectFile.query

    if project_id is not None:
        proj_q = proj_q.filter(Project.id == project_id)
        scan_q = scan_q.filter(Scan.project_id == project_id)
        finding_q = finding_q.filter(Finding.project_id == project_id)
        file_q = file_q.filter(ProjectFile.project_id == project_id)

    projects = proj_q.order_by(Project.risk_score.desc(), Project.created_at.desc()).all()
    scans = scan_q.order_by(Scan.created_at.desc()).all()
    findings = finding_q.order_by(Finding.detected_at.desc()).all()

    active_scans_count = sum(1 for s in scans if s.status in {"queued", "running"})
    total_files_scanned = sum(s.files_scanned for s in scans if s.status == "completed")

    # Distinct detected languages (excluding Unsupported / Binary)
    lang_rows = (
        file_q.with_entities(ProjectFile.language)
        .filter(~ProjectFile.language.in_(("Unsupported", "Binary", "Unknown")))
        .distinct()
        .all()
    )
    detected_languages = sorted({row[0] for row in lang_rows if row[0]})

    sev_counts = Counter(f.severity for f in findings)
    open_findings = [f for f in findings if f.status not in _RESOLVED_STATUSES]
    resolved_findings = [f for f in findings if f.status == _STATUS_RESOLVED]

    # Charts 1-3: Severity, Language, Category
    severity_labels = ["Critical", "High", "Medium", "Low", "Informational"]
    severity_series = [sev_counts.get(lbl, 0) for lbl in severity_labels]

    lang_counts = Counter(f.language for f in findings if f.language)
    top_langs = lang_counts.most_common(10)

    cat_counts = Counter(f.category for f in findings if f.category)
    top_cats = cat_counts.most_common(10)

    # Chart 4: Scan Activity Over Time (grouped by date YYYY-MM-DD)
    timeline_scans: Counter[str] = Counter()
    timeline_findings: Counter[str] = Counter()
    for s in reversed(scans[:60]):
        if s.created_at:
            day = s.created_at.strftime("%Y-%m-%d")
            timeline_scans[day] += 1
            timeline_findings[day] += s.total_findings
    timeline_days = sorted(timeline_scans.keys())

    # Chart 5: Open vs Resolved
    open_vs_resolved = {
        "Open": len(open_findings),
        _STATUS_RESOLVED: len(resolved_findings),
        _STATUS_FALSE_POSITIVE: sum(1 for f in findings if f.status == _STATUS_FALSE_POSITIVE),
        _STATUS_ACCEPTED_RISK: sum(1 for f in findings if f.status == _STATUS_ACCEPTED_RISK),
    }

    # Chart 6 & 7: Project Overview & Most Vulnerable Projects
    project_overview = []
    for proj in projects[:8]:
        p_findings = [f for f in findings if f.project_id == proj.id]
        project_overview.append(
            {
                "id": proj.id,
                "name": proj.name,
                "risk_score": proj.risk_score,
                "total": len(p_findings),
                "critical_high": sum(1 for f in p_findings if f.severity in {"Critical", "High"}),
            }
        )
    most_vulnerable = sorted(
        project_overview, key=lambda p: (p["risk_score"], p["critical_high"]), reverse=True
    )[:6]

    # Recent activity feeds
    recent_scans = [s for s in scans if s.status == "completed"][:6]
    latest_findings = findings[:6]
    newly_resolved = (
        finding_q.filter(Finding.status == _STATUS_RESOLVED)
        .order_by(Finding.updated_at.desc())
        .limit(6)
        .all()
    )
    recent_projects = sorted(projects, key=lambda p: p.created_at, reverse=True)[:5]
    recent_notifications = (
        Notification.query.order_by(Notification.created_at.desc()).limit(6).all()
    )
    recent_audit = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(8).all()

    return {
        "kpis": {
            "total_projects": len(projects),
            "total_scans": len(scans),
            "total_files_scanned": total_files_scanned,
            "languages_detected_count": len(detected_languages),
            "detected_languages": detected_languages,
            "total_vulnerabilities": len(findings),
            "critical_findings": sev_counts.get("Critical", 0),
            "high_findings": sev_counts.get("High", 0),
            "medium_findings": sev_counts.get("Medium", 0),
            "low_findings": sev_counts.get("Low", 0),
            "resolved_findings": len(resolved_findings),
            "active_scans": active_scans_count,
        },
        "charts": {
            "by_severity": {"labels": severity_labels, "values": severity_series},
            "by_language": {
                "labels": [k for k, _ in top_langs],
                "values": [v for _, v in top_langs],
            },
            "by_category": {
                "labels": [k for k, _ in top_cats],
                "values": [v for _, v in top_cats],
            },
            "activity_over_time": {
                "labels": timeline_days,
                "scans": [timeline_scans[d] for d in timeline_days],
                "findings": [timeline_findings[d] for d in timeline_days],
            },
            "open_vs_resolved": {
                "labels": list(open_vs_resolved.keys()),
                "values": list(open_vs_resolved.values()),
            },
            "project_overview": project_overview,
            "most_vulnerable_projects": most_vulnerable,
        },
        "recent": {
            "scans": recent_scans,
            "findings": latest_findings,
            "resolved": newly_resolved,
            "projects": recent_projects,
            "notifications": recent_notifications,
            "activities": recent_audit,
        },
    }
