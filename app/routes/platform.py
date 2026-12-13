"""Settings, Notifications, Integrations, Intelligence, Audit Logs, and Phase 7-9 route shells."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from app.analysis.cwe_owasp_catalog import list_cwe_catalog
from app.analysis.language_detector import list_supported_languages
from app.scanners.registry import probe_all_scanners
from app.services import (
    audit_service,
    notification_service,
    rule_service,
    settings_service,
)

platform_bp = Blueprint("platform", __name__)


@platform_bp.get("/settings")
def settings_page():
    pref = settings_service.get_user_preferences()
    return render_template("settings.html", active_nav="settings", pref=pref)


@platform_bp.post("/api/settings/preferences")
def api_update_preferences():
    data = request.get_json(silent=True) or request.form
    try:
        pref = settings_service.update_user_preferences(
            theme=data.get("theme"),
            sidebar_collapsed=(
                str(data["sidebar_collapsed"]).lower() in {"true", "1", "yes"}
                if "sidebar_collapsed" in data and data["sidebar_collapsed"] is not None
                else None
            ),
            items_per_page=int(data["items_per_page"]) if data.get("items_per_page") else None,
            default_scan_profile=data.get("default_scan_profile"),
            enable_network_advisory=(
                str(data["enable_network_advisory"]).lower() in {"true", "1", "yes", "on"}
                if "enable_network_advisory" in data and data["enable_network_advisory"] is not None
                else None
            ),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(
        {
            "theme": pref.theme,
            "sidebar_collapsed": pref.sidebar_collapsed,
            "items_per_page": pref.items_per_page,
            "default_scan_profile": pref.default_scan_profile,
            "enable_network_advisory": pref.enable_network_advisory,
        }
    )


@platform_bp.get("/notifications")
def notifications_page():
    severity = request.args.get("severity") or None
    unread = request.args.get("unread") == "1"
    items = notification_service.list_notifications(unread_only=unread, severity=severity)
    return render_template(
        "notifications.html",
        active_nav="notifications",
        notifications=items,
        unread_only=unread,
        severity_filter=severity,
    )


@platform_bp.get("/api/notifications")
def api_list_notifications():
    limit = int(request.args.get("limit", 25))
    items = notification_service.list_notifications(limit=limit)
    return jsonify(
        {
            "unread_count": notification_service.get_unread_count(),
            "notifications": [
                {
                    "id": n.id,
                    "event_type": n.event_type,
                    "severity": n.severity,
                    "title": n.title,
                    "message": n.message,
                    "is_read": n.is_read,
                    "created_at": n.created_at.isoformat() if n.created_at else None,
                }
                for n in items
            ],
        }
    )


@platform_bp.post("/api/notifications/<int:notif_id>/read")
def api_mark_notification_read(notif_id: int):
    n = notification_service.mark_notification_read(notif_id)
    if n is None:
        return jsonify({"error": "Notification not found"}), 404
    return jsonify({"id": n.id, "is_read": n.is_read})


@platform_bp.post("/api/notifications/mark-all-read")
def api_mark_all_read():
    count = notification_service.mark_all_notifications_read()
    return jsonify({"marked": count})


@platform_bp.get("/integrations")
def integrations_page():
    engines = rule_service.list_engine_statuses()
    return render_template("integrations.html", active_nav="integrations", engines=engines)


@platform_bp.post("/api/integrations/probe")
def api_probe_integrations():
    statuses = probe_all_scanners(sync_db=True)
    return jsonify(
        {
            "engines": [
                {
                    "name": s.name,
                    "display_name": s.display_name,
                    "is_available": s.is_available,
                    "version": s.version,
                    "status_message": s.status_message,
                }
                for s in statuses
            ]
        }
    )


@platform_bp.get("/intelligence")
def intelligence_page():
    cwes = list_cwe_catalog()
    languages = list_supported_languages()
    engines = rule_service.list_engine_statuses()
    return render_template(
        "intelligence.html",
        active_nav="intelligence",
        cwes=cwes,
        languages=languages,
        engines=engines,
    )


@platform_bp.get("/audit-logs")
def audit_logs_page():
    logs = audit_service.list_audit_logs(limit=150)
    return render_template("audit_logs.html", active_nav="audit_logs", logs=logs)


@platform_bp.get("/help")
def help_page():
    return render_template("help.html", active_nav="help")
