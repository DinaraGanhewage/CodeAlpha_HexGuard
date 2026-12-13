"""Projects management blueprint."""

from __future__ import annotations

from flask import Blueprint, abort, jsonify, redirect, render_template, request, url_for

from app.services import project_service

projects_bp = Blueprint("projects", __name__)
_ERR_PROJECT_NOT_FOUND = "Project not found"


@projects_bp.get("/projects")
def list_projects_page():
    """Render Projects management list."""
    projects = project_service.list_projects()
    return render_template("projects.html", active_nav="projects", projects=projects)


@projects_bp.get("/projects/<int:project_id>")
def project_detail_page(project_id: int):
    """Render single project overview, languages, scan history, findings, and settings."""
    summary = project_service.get_project_summary(project_id)
    if summary is None:
        abort(404)
    return render_template(
        "project_detail.html",
        active_nav="projects",
        summary=summary,
        project=summary["project"],
    )


@projects_bp.get("/api/projects")
def api_list_projects():
    projects = project_service.list_projects()
    return jsonify(
        {
            "projects": [
                {
                    "id": p.id,
                    "name": p.name,
                    "slug": p.slug,
                    "source_type": p.source_type,
                    "source_location": p.source_location,
                    "risk_score": p.risk_score,
                    "last_scan_at": p.last_scan_at.isoformat() if p.last_scan_at else None,
                }
                for p in projects
            ]
        }
    )


@projects_bp.post("/api/projects")
def api_create_project():
    data = request.get_json(silent=True) or request.form
    name = (data.get("name") or "").strip()
    source_type = (data.get("source_type") or "directory").strip()
    source_location = (data.get("source_location") or "").strip() or None
    description = (data.get("description") or "").strip() or None
    try:
        proj = project_service.create_project(
            name=name,
            source_type=source_type,
            source_location=source_location,
            description=description,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"id": proj.id, "name": proj.name, "slug": proj.slug}), 201


@projects_bp.post("/api/projects/<int:project_id>/rename")
def api_rename_project(project_id: int):
    data = request.get_json(silent=True) or request.form
    new_name = (data.get("name") or "").strip()
    try:
        proj = project_service.rename_project(project_id, new_name)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if proj is None:
        return jsonify({"error": _ERR_PROJECT_NOT_FOUND}), 404
    return jsonify({"id": proj.id, "name": proj.name})


@projects_bp.post("/api/projects/<int:project_id>/delete")
def api_delete_project(project_id: int):
    ok = project_service.delete_project(project_id)
    if not ok:
        return jsonify({"error": _ERR_PROJECT_NOT_FOUND}), 404
    if request.is_json:
        return jsonify({"deleted": True})
    return redirect(url_for("projects.list_projects_page"))


@projects_bp.post("/api/projects/<int:project_id>/settings")
def api_update_project_settings(project_id: int):
    data = request.get_json(silent=True) or request.form
    excl_dirs_raw = data.get("excluded_dirs")
    excl_exts_raw = data.get("excluded_extensions")
    excl_dirs = (
        [x.strip() for x in str(excl_dirs_raw).split(",") if x.strip()]
        if isinstance(excl_dirs_raw, str)
        else excl_dirs_raw
    )
    excl_exts = (
        [x.strip() for x in str(excl_exts_raw).split(",") if x.strip()]
        if isinstance(excl_exts_raw, str)
        else excl_exts_raw
    )
    setting = project_service.update_project_settings(
        project_id,
        default_profile=data.get("default_profile"),
        auto_detect_languages=str(data.get("auto_detect_languages", "true")).lower() in {"true", "1", "on", "yes"},
        excluded_dirs=excl_dirs,
        excluded_extensions=excl_exts,
        watch_path=data.get("watch_path"),
    )
    if setting is None:
        return jsonify({"error": _ERR_PROJECT_NOT_FOUND}), 404
    return jsonify({"updated": True, "default_profile": setting.default_profile})
