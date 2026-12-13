"""Security and system notification service."""

from __future__ import annotations

from app.extensions import db
from app.models.notification import Notification
from app.security.secret_masker import mask_text


def create_notification(
    *,
    event_type: str,
    title: str,
    message: str,
    severity: str = "Informational",
    project_id: int | None = None,
    scan_id: int | None = None,
    finding_id: int | None = None,
    commit: bool = True,
) -> Notification:
    """Create a secret-masked security or operational notification."""
    notif = Notification(
        event_type=event_type,
        severity=severity,
        title=mask_text(title)[:200],
        message=mask_text(message),
        project_id=project_id,
        scan_id=scan_id,
        finding_id=finding_id,
    )
    db.session.add(notif)
    if commit:
        db.session.commit()
    return notif


def list_notifications(
    *,
    unread_only: bool = False,
    severity: str | None = None,
    event_type: str | None = None,
    limit: int = 100,
) -> list[Notification]:
    """Return notifications ordered newest-first."""
    query = Notification.query
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))
    if severity:
        query = query.filter(Notification.severity == severity)
    if event_type:
        query = query.filter(Notification.event_type == event_type)
    return query.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit).all()


def get_unread_count() -> int:
    """Return count of unread notifications."""
    return Notification.query.filter(Notification.is_read.is_(False)).count()


def mark_notification_read(notification_id: int) -> Notification | None:
    """Mark one notification read."""
    notif = db.session.get(Notification, notification_id)
    if notif is None:
        return None
    notif.is_read = True
    db.session.commit()
    return notif


def mark_all_notifications_read() -> int:
    """Mark all unread notifications as read and return updated row count."""
    updated = Notification.query.filter(Notification.is_read.is_(False)).update(
        {Notification.is_read: True}, synchronize_session=False
    )
    db.session.commit()
    return int(updated)
