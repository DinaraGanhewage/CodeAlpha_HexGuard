"""Report SQLAlchemy model for generated audit artifacts."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.scan import Scan


class Report(BaseModel):
    """Generated security review report metadata."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uuid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    report_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_format: Mapped[str] = mapped_column(
        String(16), nullable=False, index=True
    )  # pdf | html | json | csv | sarif | sbom
    report_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="scan"
    )  # scan | filtered | comparison | sbom
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    scan: Mapped["Scan | None"] = relationship(back_populates="reports")
