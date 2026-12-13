"""Project, ProjectFile, and ProjectSetting SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, CASCADE_ALL, ONDELETE_CASCADE, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.dependency import Dependency
    from app.models.finding import Finding
    from app.models.manual_review import ManualReview
    from app.models.scan import Scan


class Project(BaseModel):
    """Audited software project or workspace."""

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uuid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(180), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="directory"
    )  # directory | upload | zip | git
    source_location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    detected_languages_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="project", cascade=CASCADE_ALL, order_by="desc(Scan.created_at)"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="project", cascade=CASCADE_ALL
    )
    project_files: Mapped[list["ProjectFile"]] = relationship(
        back_populates="project", cascade=CASCADE_ALL
    )
    dependencies: Mapped[list["Dependency"]] = relationship(
        back_populates="project", cascade=CASCADE_ALL
    )
    manual_reviews: Mapped[list["ManualReview"]] = relationship(
        back_populates="project", cascade=CASCADE_ALL
    )
    setting: Mapped["ProjectSetting | None"] = relationship(
        back_populates="project", uselist=False, cascade=CASCADE_ALL
    )


class ProjectFile(BaseModel):
    """Immutable per-scan file record preserving language, coverage, and snapshot metadata."""

    __tablename__ = "project_files"
    __table_args__ = (
        Index("ix_project_files_scan_relpath", "scan_id", "relative_path"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete=ONDELETE_CASCADE), nullable=False, index=True
    )
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete=ONDELETE_CASCADE), nullable=False, index=True
    )
    relative_path: Mapped[str] = mapped_column(String(512), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    extension: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    file_category: Mapped[str] = mapped_column(
        String(32), nullable=False, default="other"
    )  # source | config | dependency_manifest | binary | other
    language: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    coverage_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Unsupported"
    )  # Full | Partial | Unsupported | Failed
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    line_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    is_binary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    content_snapshot: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    project: Mapped["Project"] = relationship(back_populates="project_files")
    scan: Mapped["Scan"] = relationship(back_populates="files")


class ProjectSetting(BaseModel):
    """Per-project scan defaults, exclusions, and watch directory configuration."""

    __tablename__ = "project_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete=ONDELETE_CASCADE), unique=True, nullable=False
    )
    default_profile: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    auto_detect_languages: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    included_languages_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    excluded_dirs_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    excluded_extensions_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    watch_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    watch_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    project: Mapped["Project"] = relationship(back_populates="setting")
