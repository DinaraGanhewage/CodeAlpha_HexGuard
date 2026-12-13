"""HexGuard Flask application factory."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Request, abort, jsonify, request
from sqlalchemy import event
from werkzeug.exceptions import HTTPException

from app.bootstrap import seed_defaults
from app.config import get_config
from app.extensions import db, migrate, socketio
from app.routes import register_blueprints
from app.security.secret_masker import SecretMaskingFilter


def _ensure_runtime_directories(app: Flask) -> None:
    """Ensure writable data, staging, reports, logs, and rules directories exist."""
    for key in (
        "DATA_DIR",
        "TEMP_STAGING_DIR",
        "UPLOAD_DIR",
        "REPO_CLONE_DIR",
        "REPORTS_DIR",
        "LOGS_DIR",
        "RULES_DIR",
    ):
        path = app.config.get(key)
        if isinstance(path, Path):
            path.mkdir(parents=True, exist_ok=True)


def _configure_logging(app: Flask) -> None:
    """Configure secret-masked operational logging."""
    if app.config.get("TESTING"):
        return

    logs_dir: Path = app.config["LOGS_DIR"]
    log_file = logs_dir / "hexguard.log"

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    mask_filter = SecretMaskingFilter()

    if not any(isinstance(h, RotatingFileHandler) for h in app.logger.handlers):
        file_handler = RotatingFileHandler(
            log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(mask_filter)
        app.logger.addHandler(file_handler)

    app.logger.setLevel(logging.INFO)
    app.logger.addFilter(mask_filter)


class _HexGuardRequest(Request):
    """Allow large multi-file folder uploads beyond Werkzeug's 1000-part default."""

    max_form_parts = 5000


def _reject_cross_origin():
    """Return JSON 403 for API endpoints or abort 403 for HTML routes."""
    message = "Cross-origin state-changing request rejected."
    if request.path.startswith("/api/"):
        return jsonify({"error": message}), 403
    abort(403, description=message)


def _enforce_same_origin_mutations(app: Flask) -> None:
    """Reject cross-origin browser state-changing requests via Origin/Referer host check."""

    @app.before_request
    def _check_origin():
        from urllib.parse import urlparse

        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return None
        origin = (request.headers.get("Origin") or request.headers.get("Referer") or "").strip()
        if not origin:
            return None
        if origin.lower() == "null":
            return _reject_cross_origin()
        parsed = urlparse(origin)
        if parsed.netloc and parsed.netloc.lower() != request.host.lower():
            return _reject_cross_origin()
        return None


def _configure_sqlite_pragmas(app: Flask) -> None:
    """Enable SQLite foreign-key cascading on every connection for the active engine."""
    with app.app_context():
        engine = db.engine
        if engine.dialect.name != "sqlite" or getattr(engine, "_hg_fk_hooked", False):
            return

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _conn_record) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        setattr(engine, "_hg_fk_hooked", True)


def _register_api_error_handlers(app: Flask) -> None:
    """Return structured JSON errors for `/api/*` failures including 413 and unexpected 500s."""

    @app.errorhandler(HTTPException)
    def _handle_http_error(exc: HTTPException):
        if not request.path.startswith("/api/"):
            return exc
        msg = exc.description or exc.name
        if exc.code == 413:
            msg = "Upload payload exceeds maximum configured request size. Use Local File/Folder Path or ZIP upload."
        return jsonify({"error": msg}), (exc.code or 500)

    @app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception):
        if not request.path.startswith("/api/"):
            raise exc
        app.logger.exception("Unhandled API error on %s", request.path)
        return jsonify({"error": f"Server error: {exc}"}), 500


def create_app(
    config_name: str | None = None,
    config_overrides: dict | None = None,
    *,
    auto_init_db: bool = True,
) -> Flask:
    """Create and configure the HexGuard Flask application instance."""
    # Localhost-bound workspace with SameSite=Lax + explicit Origin verification below
    flask_app = Flask(__name__, template_folder="templates", static_folder="static")  # NOSONAR
    flask_app.request_class = _HexGuardRequest
    flask_app.config.from_object(get_config(config_name))
    if config_overrides:
        flask_app.config.update(config_overrides)

    _ensure_runtime_directories(flask_app)
    _configure_logging(flask_app)
    _enforce_same_origin_mutations(flask_app)

    db.init_app(flask_app)
    # Import models before Migrate init so Alembic detects full metadata
    import app.models  # noqa: F401

    _configure_sqlite_pragmas(flask_app)
    migrate.init_app(flask_app, db, directory=str(flask_app.config["BASE_DIR"] / "migrations"))
    socketio.init_app(flask_app)

    register_blueprints(flask_app)
    _register_api_error_handlers(flask_app)

    @flask_app.context_processor
    def inject_global_shell_state():
        from sqlalchemy import inspect
        from app.models.project import Project
        from app.models.scan import Scan
        from app.models.scanner import ScannerEngine

        if "users" not in inspect(db.engine).get_table_names():
            return {
                "user_pref": None,
                "shell_projects": [],
                "unread_notif_count": 0,
                "active_scans_count": 0,
                "available_engines_count": 0,
                "total_engines_count": 0,
            }
        from app.services import notification_service, settings_service

        pref = settings_service.get_user_preferences()
        projects = Project.query.order_by(Project.name.asc()).all()
        active_scans = Scan.query.filter(Scan.status.in_(("queued", "running"))).count()
        engines = ScannerEngine.query.all()
        return {
            "user_pref": pref,
            "shell_projects": projects,
            "unread_notif_count": notification_service.get_unread_count(),
            "active_scans_count": active_scans,
            "available_engines_count": sum(1 for e in engines if e.is_available),
            "total_engines_count": len(engines),
        }

    if auto_init_db:
        with flask_app.app_context():
            seed_defaults(force_create_tables=bool(flask_app.config.get("TESTING")))
            from sqlalchemy import inspect
            if "scanner_rules" in inspect(db.engine).get_table_names():
                from app.services.rule_service import sync_rules_to_db
                from app.services.scan_orchestrator import recover_interrupted_scans

                sync_rules_to_db()
                recover_interrupted_scans()

    return flask_app
