"""Scan History, Multi-Factor Comparison, and Multi-Format Reports blueprint."""

from __future__ import annotations

from typing import Any

from flask import (
    Blueprint,
    abort,
    jsonify,
    render_template,
    request,
    send_file,
    url_for,
)

from app.models.scan import Scan
from app.services import (
    comparison_service,
    history_service,
    project_service,
    report_service,
)

reports_history_bp = Blueprint("reports_history", __name__)


def _parse_int(raw: str | None) -> int | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Scan History
# ---------------------------------------------------------------------------


@reports_history_bp.get("/history")
def history_page():
    """Render searchable, filterable Scan History preserved independently of disk files."""
    proj_id = _parse_int(request.args.get("project_id"))
    scan_type = request.args.get("scan_type") or None
    status = request.args.get("status") or None
    search = request.args.get("search") or None
    date_from = request.args.get("date_from") or None
    date_to = request.args.get("date_to") or None

    scans = history_service.list_scan_history(
        project_id=proj_id,
        scan_type=scan_type,
        status=status,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    return render_template(
        "scan_history.html",
        active_nav="history",
        scans=scans,
        projects=project_service.list_projects(),
        filters={
            "project_id": proj_id,
            "scan_type": scan_type or "",
            "status": status or "",
            "search": search or "",
            "date_from": date_from or "",
            "date_to": date_to or "",
        },
    )


@reports_history_bp.get("/history/<scan_ref>")
def scan_detail_page(scan_ref: str):
    """Render immutable historical scan snapshot including findings, coverage, and files."""
    snapshot = history_service.get_historical_scan_snapshot(scan_ref)
    if snapshot is None:
        abort(404)
    return render_template(
        "scan_detail.html",
        active_nav="history",
        **snapshot,
    )


@reports_history_bp.post("/api/history/<scan_ref>/rerun")
def api_rerun_historical_scan(scan_ref: str):
    """Re-execute a previous scan configuration cleanly."""
    data = request.get_json(silent=True) or {}
    background = bool(data.get("background", False))
    try:
        new_scan = history_service.rerun_scan_from_history(scan_ref, background=background)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(
        {
            "scan_id": new_scan.id,
            "scan_code": new_scan.scan_code,
            "status": new_scan.status,
            "detail_url": url_for("reports_history.scan_detail_page", scan_ref=new_scan.scan_code),
        }
    )


# ---------------------------------------------------------------------------
# Scan Comparison
# ---------------------------------------------------------------------------


@reports_history_bp.get("/compare")
def compare_page():
    """Interactive multi-factor Scan Comparison between two scans of the same project."""
    scans = (
        Scan.query.filter_by(status="completed")
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(80)
        .all()
    )
    base_id = request.args.get("baseline_id")
    target_id = request.args.get("target_id")
    comparison_result: dict[str, Any] | None = None
    compare_error: str | None = None

    if base_id and target_id:
        try:
            comparison_result = comparison_service.compare_scans(base_id, target_id)
        except ValueError as exc:
            compare_error = str(exc)

    return render_template(
        "comparison.html",
        active_nav="compare",
        scans=scans,
        selected_baseline=base_id or "",
        selected_target=target_id or "",
        comparison=comparison_result,
        compare_error=compare_error,
    )


@reports_history_bp.get("/api/compare")
def api_compare_scans():
    """Return JSON comparison diff for baseline_id and target_id."""
    base_id = request.args.get("baseline_id")
    target_id = request.args.get("target_id")
    if not base_id or not target_id:
        return jsonify({"error": "Both baseline_id and target_id are required."}), 400
    try:
        result = comparison_service.compare_scans(base_id, target_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(
        {
            "baseline_scan": result["baseline_scan"].scan_code,
            "target_scan": result["target_scan"].scan_code,
            "previous_count": result["previous_count"],
            "current_count": result["current_count"],
            "exact_match_count": result["exact_match_count"],
            "approximate_match_count": result["approximate_match_count"],
            "newly_introduced": result["newly_introduced"],
            "resolved": result["resolved"],
            "persistent": result["persistent"],
            "severity_changes": result["severity_changes"],
            "newly_affected_files": result["newly_affected_files"],
            "fixed_files": result["fixed_files"],
            "improvement_pct": result["improvement_pct"],
        }
    )


# ---------------------------------------------------------------------------
# Reports & Exports
# ---------------------------------------------------------------------------


@reports_history_bp.get("/reports")
def reports_page():
    """Render Reports & Exports builder and generated audit deliverables."""
    from app.models.report import Report

    reports = Report.query.order_by(Report.created_at.desc(), Report.id.desc()).limit(100).all()
    scans = (
        Scan.query.filter_by(status="completed")
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(60)
        .all()
    )
    projects = project_service.list_projects()
    return render_template(
        "reports.html",
        active_nav="reports",
        reports=reports,
        scans=scans,
        projects=projects,
    )


@reports_history_bp.post("/api/reports/generate")
def api_generate_report():
    """Generate a PDF, HTML, JSON, CSV, SARIF, or SBOM security report."""
    data = request.get_json(silent=True) or request.form.to_dict()
    fmt = str(data.get("report_format") or data.get("format") or "pdf").lower()
    scope = str(data.get("scope") or "scan").lower()
    scan_ref = data.get("scan_id") or data.get("scan_code") or None
    proj_id = _parse_int(str(data.get("project_id") or ""))
    base_ref = data.get("baseline_scan_id") or None
    target_ref = data.get("target_scan_id") or None
    title = (data.get("title") or "").strip() or None
    filters = {
        k: v
        for k, v in {
            "severity": data.get("severity"),
            "status": data.get("status"),
            "language": data.get("language"),
            "provenance": data.get("provenance"),
        }.items()
        if v
    }

    try:
        report = report_service.generate_report(
            report_format=fmt,
            scope=scope,
            scan_ref=scan_ref,
            project_id=proj_id,
            baseline_ref=base_ref,
            target_ref=target_ref,
            filters=filters or None,
            title=title,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return (
        jsonify(
            {
                "id": report.id,
                "report_code": report.report_code,
                "title": report.title,
                "report_format": report.report_format,
                "report_scope": report.report_scope,
                "file_size_bytes": report.file_size_bytes,
                "download_url": url_for("reports_history.download_report", report_id=report.id),
            }
        ),
        201,
    )


@reports_history_bp.get("/reports/<int:report_id>/download")
def download_report(report_id: int):
    """Safely serve a generated report file stored within REPORTS_DIR."""
    try:
        row, safe_path = report_service.resolve_safe_report_download(report_id)
    except ValueError as exc:
        abort(404, description=str(exc))

    return send_file(
        safe_path,
        as_attachment=True,
        download_name=safe_path.name,
    )
