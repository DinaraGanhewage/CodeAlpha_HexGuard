"""Dashboard overview and global search blueprint."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.scanner import ScannerRule
from app.services.finding_service import get_dashboard_metrics

dashboard_bp = Blueprint("dashboard", __name__)


def _parse_project_id() -> int | None:
    raw = request.args.get("project_id", "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


@dashboard_bp.get("/dashboard")
def index():
    """Render the main HexGuard cybersecurity dashboard overview."""
    project_id = _parse_project_id()
    metrics = get_dashboard_metrics(project_id=project_id)
    return render_template(
        "dashboard.html",
        active_nav="dashboard",
        metrics=metrics,
        selected_project_id=project_id,
    )


@dashboard_bp.get("/api/dashboard/metrics")
def api_dashboard_metrics():
    """Return live dashboard KPI and chart payloads as JSON."""
    project_id = _parse_project_id()
    metrics = get_dashboard_metrics(project_id=project_id)
    return jsonify(
        {
            "kpis": metrics["kpis"],
            "charts": metrics["charts"],
        }
    )


@dashboard_bp.get("/api/search")
def api_global_search():
    """Search across projects, scans, findings, and security rules."""
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        return jsonify({"results": []})

    like_q = f"%{q}%"
    results: list[dict] = []

    for proj in Project.query.filter(Project.name.ilike(like_q)).limit(4).all():
        results.append(
            {
                "kind": "Project",
                "label": proj.name,
                "subtitle": f"Risk {proj.risk_score}",
                "url": f"/projects/{proj.id}",
            }
        )

    for scan in Scan.query.filter(Scan.scan_code.ilike(like_q)).limit(4).all():
        results.append(
            {
                "kind": "Scan",
                "label": scan.scan_code,
                "subtitle": f"{scan.profile} • {scan.status} • {scan.total_findings} findings",
                "url": f"/projects/{scan.project_id}",
            }
        )

    for f in (
        Finding.query.filter(
            (Finding.title.ilike(like_q)) | (Finding.file_path.ilike(like_q)) | (Finding.cwe_id.ilike(like_q))
        )
        .limit(5)
        .all()
    ):
        results.append(
            {
                "kind": f.severity,
                "label": f.title,
                "subtitle": f"{f.file_path}:{f.line_start}",
                "url": f"/findings/{f.id}",
            }
        )

    for r in ScannerRule.query.filter((ScannerRule.rule_id.ilike(like_q)) | (ScannerRule.name.ilike(like_q))).limit(3).all():
        results.append(
            {
                "kind": "Rule",
                "label": r.rule_id,
                "subtitle": r.name,
                "url": f"/rules?search={r.rule_id}",
            }
        )

    return jsonify({"results": results[:14]})
