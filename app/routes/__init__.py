"""Flask Blueprint registration."""

from __future__ import annotations

from flask import Flask

from app.routes.dashboard import dashboard_bp
from app.routes.explorer import explorer_bp
from app.routes.health import health_bp
from app.routes.monitoring import monitoring_bp
from app.routes.operations import operations_bp
from app.routes.platform import platform_bp
from app.routes.projects import projects_bp
from app.routes.reports_history import reports_history_bp
from app.routes.scans import scans_bp


def register_blueprints(app: Flask) -> None:
    """Register all active HexGuard Flask blueprints."""
    app.register_blueprint(health_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(projects_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(explorer_bp)
    app.register_blueprint(operations_bp)
    app.register_blueprint(reports_history_bp)
    app.register_blueprint(platform_bp)
