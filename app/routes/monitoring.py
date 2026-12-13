"""Real-Time Live Monitor blueprint powered by Watchdog and Flask-SocketIO."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request

from app.monitoring.file_monitor import live_monitor_manager
from app.security.ingestion_guard import IngestionError
from app.services import audit_service, project_service

monitoring_bp = Blueprint("monitoring", __name__)


@monitoring_bp.get("/live-monitor")
def live_monitor_page():
    """Render the dedicated Live Monitor page."""
    projects = project_service.list_projects()
    status = live_monitor_manager.get_status()
    return render_template(
        "live_monitor.html",
        active_nav="live_monitor",
        projects=projects,
        monitor_status=status,
    )


@monitoring_bp.get("/api/monitor/status")
def api_monitor_status():
    """Return live telemetry of the active monitoring session."""
    return jsonify(live_monitor_manager.get_status())


@monitoring_bp.post("/api/monitor/start")
def api_monitor_start():
    """Start Watchdog monitoring on a validated local project directory."""
    data = request.get_json(silent=True) or request.form
    raw_dir = (data.get("directory") or "").strip()
    raw_proj_id = data.get("project_id")

    if raw_proj_id:
        project = project_service.get_project(int(raw_proj_id))
        if project is None:
            return jsonify({"error": "Project not found."}), 404
        if not raw_dir:
            raw_dir = (
                (project.setting.watch_path if project.setting else None)
                or project.source_location
                or ""
            )
    else:
        if not raw_dir:
            return jsonify({"error": "Project or directory path is required."}), 400
        project = project_service.get_or_create_project(
            name=f"Monitored - {raw_dir.rstrip('/\\').split('/')[-1].split('\\')[-1]}",
            source_type="directory",
            source_location=raw_dir,
        )

    try:
        app_obj = current_app._get_current_object()  # type: ignore[attr-defined]
        status = live_monitor_manager.start(app_obj, project.id, raw_dir)
    except (IngestionError, ValueError, OSError) as exc:
        return jsonify({"error": str(exc)}), 400

    audit_service.record_audit_log(
        action="live_monitor_started",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        summary=f"Started Live Monitor on {status['directory']}",
    )
    return jsonify(status)


@monitoring_bp.post("/api/monitor/pause")
def api_monitor_pause():
    return jsonify(live_monitor_manager.pause())


@monitoring_bp.post("/api/monitor/resume")
def api_monitor_resume():
    return jsonify(live_monitor_manager.resume())


@monitoring_bp.post("/api/monitor/stop")
def api_monitor_stop():
    status = live_monitor_manager.stop()
    if status.get("project_id"):
        audit_service.record_audit_log(
            action="live_monitor_stopped",
            entity_type="project",
            entity_id=status["project_id"],
            project_id=status["project_id"],
            summary="Stopped Live Monitor session",
        )
    return jsonify(status)
