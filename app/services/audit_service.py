"""Operational audit logging service with automatic secret redaction."""

from __future__ import annotations

import json
from typing import Any

from app.extensions import db
from app.models.audit import AuditLog
from app.security.secret_masker import mask_text, sanitize_mapping


def record_audit_log(
    *,
    action: str,
    entity_type: str,
    summary: str,
    entity_id: str | int | None = None,
    project_id: int | None = None,
    actor: str = "reviewer",
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Persist an operational audit log entry with all secrets masked."""
    safe_details_json = None
    if details is not None:
        safe_details_json = json.dumps(sanitize_mapping(details))

    entry = AuditLog(
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        project_id=project_id,
        summary=mask_text(summary)[:255],
        details_json=safe_details_json,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def list_audit_logs(
    *,
    limit: int = 100,
    action: str | None = None,
    entity_type: str | None = None,
    project_id: int | None = None,
) -> list[AuditLog]:
    """Query recent audit log events with optional filtering."""
    query = AuditLog.query
    if action:
        query = query.filter(AuditLog.action == action)
    if entity_type:
        query = query.filter(AuditLog.entity_type == entity_type)
    if project_id is not None:
        query = query.filter(AuditLog.project_id == project_id)
    return query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).all()
