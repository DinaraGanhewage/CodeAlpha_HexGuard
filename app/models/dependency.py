"""Dependency SQLAlchemy model for SCA and SBOM tracking."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, utc_now

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.scan import Scan


class Dependency(BaseModel):
    """Parsed dependency entry, vulnerability status, and outdated classification."""

    __tablename__ = "dependencies"
    __table_args__ = (
        Index("ix_dependencies_scan_pkg", "scan_id", "ecosystem", "package_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    manifest_path: Mapped[str] = mapped_column(String(512), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    installed_version: Mapped[str] = mapped_column(String(64), nullable=False, default="unspecified")
    latest_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dependency_scope: Mapped[str] = mapped_column(
        String(16), nullable=False, default="direct"
    )  # direct | transitive | unknown
    is_vulnerable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_outdated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="Informational")
    cve_ids_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    advisory_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    license_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    purl: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scanner_name: Mapped[str] = mapped_column(String(64), nullable=False, default="hexguard-sca")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    project: Mapped["Project"] = relationship(back_populates="dependencies")
    scan: Mapped["Scan"] = relationship(back_populates="dependencies")
