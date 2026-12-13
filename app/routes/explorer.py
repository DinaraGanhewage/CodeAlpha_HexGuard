"""Read-only interactive Code Explorer blueprint."""

from __future__ import annotations

import difflib

from flask import Blueprint, jsonify, render_template, request

from app.models.finding import Finding
from app.models.project import ProjectFile
from app.models.scan import Scan
from app.security.secret_masker import mask_text
from app.services import project_service

explorer_bp = Blueprint("explorer", __name__)

_SEV_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}


def _resolve_scan(project_id: int | None, scan_id: int | None) -> Scan | None:
    if scan_id is not None:
        return Scan.query.filter_by(id=scan_id).first()
    if project_id is not None:
        return (
            Scan.query.filter(
                Scan.project_id == project_id,
                Scan.status.in_(("completed", "running")),
            )
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .first()
        )
    return (
        Scan.query.filter(Scan.status.in_(("completed", "running")))
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .first()
    )


@explorer_bp.get("/code-explorer")
def code_explorer_page():
    """Render the interactive read-only Code Explorer."""
    projects = project_service.list_projects()
    raw_proj = request.args.get("project_id")
    raw_scan = request.args.get("scan_id")
    selected_proj_id = int(raw_proj) if raw_proj and raw_proj.isdigit() else (projects[0].id if projects else None)
    selected_scan_id = int(raw_scan) if raw_scan and raw_scan.isdigit() else None
    scans = (
        Scan.query.filter_by(project_id=selected_proj_id).order_by(Scan.created_at.desc()).all()
        if selected_proj_id
        else []
    )
    return render_template(
        "code_explorer.html",
        active_nav="code_explorer",
        projects=projects,
        selected_project_id=selected_proj_id,
        selected_scan_id=selected_scan_id,
        scans=scans,
    )


@explorer_bp.get("/api/code-explorer/tree")
def api_explorer_tree():
    """Return file inventory and per-file security status for a project/scan."""
    proj_id = int(request.args["project_id"]) if request.args.get("project_id") else None
    scan_id = int(request.args["scan_id"]) if request.args.get("scan_id") else None
    scan = _resolve_scan(proj_id, scan_id)
    if scan is None:
        return jsonify({"scan_id": None, "scan_code": None, "files": []})

    files = (
        ProjectFile.query.filter_by(scan_id=scan.id)
        .order_by(ProjectFile.relative_path.asc())
        .all()
    )
    findings = Finding.query.filter_by(scan_id=scan.id).all()
    counts_by_path: dict[str, int] = {}
    max_sev_by_path: dict[str, str] = {}

    for f in findings:
        counts_by_path[f.file_path] = counts_by_path.get(f.file_path, 0) + 1
        prev = max_sev_by_path.get(f.file_path)
        if prev is None or _SEV_RANK.get(f.severity, 0) > _SEV_RANK.get(prev, 0):
            max_sev_by_path[f.file_path] = f.severity

    return jsonify(
        {
            "scan_id": scan.id,
            "scan_code": scan.scan_code,
            "project_id": scan.project_id,
            "files": [
                {
                    "path": pf.relative_path,
                    "filename": pf.filename,
                    "language": pf.language,
                    "coverage_status": pf.coverage_status,
                    "is_binary": pf.is_binary,
                    "line_count": pf.line_count,
                    "findings_count": counts_by_path.get(pf.relative_path, 0),
                    "max_severity": max_sev_by_path.get(pf.relative_path, "Clean"),
                }
                for pf in files
            ],
        }
    )


@explorer_bp.get("/api/code-explorer/file")
def api_explorer_file():
    """Return read-only file snapshot, findings, remediation preview, and previous-version diff."""
    proj_id = int(request.args["project_id"]) if request.args.get("project_id") else None
    scan_id = int(request.args["scan_id"]) if request.args.get("scan_id") else None
    rel_path = (request.args.get("path") or "").strip()
    if not rel_path:
        return jsonify({"error": "File path is required."}), 400

    scan = _resolve_scan(proj_id, scan_id)
    if scan is None:
        return jsonify({"error": "No scan found."}), 404

    pf = ProjectFile.query.filter_by(scan_id=scan.id, relative_path=rel_path).first()
    if pf is None:
        return jsonify({"error": "File not found in scan snapshot."}), 404

    content = mask_text(pf.content_snapshot or "") if not pf.is_binary else "[Binary file cannot be displayed as source]"

    findings = (
        Finding.query.filter_by(scan_id=scan.id, file_path=rel_path)
        .order_by(Finding.line_start.asc())
        .all()
    )

    # Previous scan version comparison if an earlier snapshot exists
    prev_scan = (
        Scan.query.filter(
            Scan.project_id == scan.project_id,
            Scan.id < scan.id,
            Scan.status == "completed",
        )
        .order_by(Scan.id.desc())
        .first()
    )
    diff_lines: list[str] = []
    prev_scan_code = None
    if prev_scan is not None:
        prev_pf = ProjectFile.query.filter_by(scan_id=prev_scan.id, relative_path=rel_path).first()
        if prev_pf is not None and prev_pf.content_snapshot is not None:
            prev_scan_code = prev_scan.scan_code
            diff_lines = list(
                difflib.unified_diff(
                    mask_text(prev_pf.content_snapshot).splitlines(),
                    content.splitlines(),
                    fromfile=f"{prev_scan.scan_code}/{rel_path}",
                    tofile=f"{scan.scan_code}/{rel_path}",
                    lineterm="",
                )
            )

    return jsonify(
        {
            "scan_id": scan.id,
            "scan_code": scan.scan_code,
            "path": pf.relative_path,
            "language": pf.language,
            "coverage_status": pf.coverage_status,
            "is_binary": pf.is_binary,
            "content": content,
            "previous_scan_code": prev_scan_code,
            "diff_lines": diff_lines,
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "line_start": f.line_start,
                    "line_end": f.line_end,
                    "cwe_id": f.cwe_id,
                    "owasp_category": f.owasp_category,
                    "scanner_name": f.scanner_name,
                    "rule_id": f.rule_id,
                    "status": f.status,
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "code_snippet": f.code_snippet,
                    "secure_code_example": f.secure_code_example,
                }
                for f in findings
            ],
        }
    )


@explorer_bp.get("/api/code-explorer/search")
def api_explorer_search():
    """Search across source snapshots in the active scan."""
    proj_id = int(request.args["project_id"]) if request.args.get("project_id") else None
    scan_id = int(request.args["scan_id"]) if request.args.get("scan_id") else None
    query_str = (request.args.get("q") or "").strip().lower()
    if len(query_str) < 2:
        return jsonify({"matches": []})

    scan = _resolve_scan(proj_id, scan_id)
    if scan is None:
        return jsonify({"matches": []})

    matches: list[dict] = []
    for pf in ProjectFile.query.filter_by(scan_id=scan.id, is_binary=False).all():
        if not pf.content_snapshot:
            continue
        for idx, raw_line in enumerate(pf.content_snapshot.splitlines(), start=1):
            if query_str in raw_line.lower():
                matches.append(
                    {
                        "path": pf.relative_path,
                        "line": idx,
                        "preview": mask_text(raw_line.strip())[:140],
                    }
                )
                if len(matches) >= 60:
                    return jsonify({"matches": matches})
    return jsonify({"matches": matches})
