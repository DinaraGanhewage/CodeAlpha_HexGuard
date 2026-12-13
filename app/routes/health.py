"""Baseline health check endpoint."""

from __future__ import annotations

from flask import Blueprint, jsonify

from app.models.scanner import ScannerEngine

health_bp = Blueprint("health", __name__)


@health_bp.get("/api/health")
def api_health():
    """Return liveness and database connectivity status."""
    engines = ScannerEngine.query.order_by(ScannerEngine.name.asc()).all()
    return jsonify(
        {
            "status": "ok",
            "application": "HexGuard",
            "database": "connected",
            "registered_engines": len(engines),
            "available_engines": [e.name for e in engines if e.is_available],
        }
    )
