"""Finding and FindingStatusHistory SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, ONDELETE_CASCADE, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.scan import Scan
    from app.models.user import User


class Finding(BaseModel):
    """Normalized automated or manual security vulnerability finding."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_project_status", "project_id", "status"),
        Index("ix_findings_project_fingerprint", "project_id", "fingerprint"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_uid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete=ONDELETE_CASCADE), nullable=False, index=True
    )
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete=ONDELETE_CASCADE), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="Medium", index=True
    )  # Critical | High | Medium | Low | Informational
    confidence: Mapped[str] = mapped_column(
        String(16), nullable=False, default="Medium"
    )  # High | Medium | Low
    language: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown", index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    line_start: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    line_end: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    context_before: Mapped[str | None] = mapped_column(Text, nullable=True)
    context_after: Mapped[str | None] = mapped_column(Text, nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    owasp_category: Mapped[str | None] = mapped_column(String(120), nullable=True)
    scanner_name: Mapped[str] = mapped_column(String(64), nullable=False, default="hexguard-builtin")
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(
        String(16), nullable=False, default="automated"
    )  # automated | manual
    is_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_config_issue: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    secure_code_example: Mapped[str | None] = mapped_column(Text, nullable=True)
    references_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="New", index=True
    )  # New | Open | In Progress | Resolved | Accepted Risk | False Positive
    suppression_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    assigned_to_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    project: Mapped["Project"] = relationship(back_populates="findings")
    scan: Mapped["Scan"] = relationship(back_populates="findings")
    assigned_to: Mapped["User | None"] = relationship()
    status_history: Mapped[list["FindingStatusHistory"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan", order_by="desc(FindingStatusHistory.changed_at)"
    )


class FindingStatusHistory(BaseModel):
    """Audit trail of status changes, suppressions, and reviewer notes per finding."""

    __tablename__ = "finding_status_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete=ONDELETE_CASCADE), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(32), nullable=False)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    changed_by: Mapped[str] = mapped_column(String(80), nullable=False, default="reviewer")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    finding: Mapped["Finding"] = relationship(back_populates="status_history")
