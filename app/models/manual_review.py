"""ManualReview SQLAlchemy model for human code inspection and checklists."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, ONDELETE_SET_NULL, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.user import User


class ManualReview(BaseModel):
    """Manual secure code review finding or checklist inspection record."""

    __tablename__ = "manual_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    review_uid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete=ONDELETE_SET_NULL), nullable=True, index=True
    )
    reviewer_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete=ONDELETE_SET_NULL), nullable=True
    )
    linked_finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id", ondelete=ONDELETE_SET_NULL), nullable=True
    )
    checklist_domain: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="Medium")
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    technical_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reviewer_comments: Mapped[str | None] = mapped_column(Text, nullable=True)
    review_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Pending", index=True
    )  # Pending | In Review | Reviewed | Issue Confirmed | Passed
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    project: Mapped["Project"] = relationship(back_populates="manual_reviews")
    reviewer: Mapped["User | None"] = relationship(back_populates="manual_reviews")
