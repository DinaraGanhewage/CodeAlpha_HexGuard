"""Scan, ScanConfiguration, and ScanJob SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, CASCADE_ALL, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.dependency import Dependency
    from app.models.finding import Finding
    from app.models.project import Project, ProjectFile
    from app.models.report import Report


class ScanConfiguration(BaseModel):
    """Reusable or historical scan execution configuration."""

    __tablename__ = "scan_configurations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, default="Default Configuration")
    profile: Mapped[str] = mapped_column(
        String(32), nullable=False, default="standard"
    )  # quick | standard | deep | custom | changed
    auto_detect_languages: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    selected_languages_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    vulnerability_categories_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity_filter_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled_scanners_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    enable_dependency_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enable_secret_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enable_config_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enable_custom_rules: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    excluded_dirs_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    excluded_extensions_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    scans: Mapped[list["Scan"]] = relationship(back_populates="configuration")


class Scan(BaseModel):
    """Immutable record of a single security scan run."""

    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_project_created", "project_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uuid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    scan_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    configuration_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_configurations.id", ondelete="SET NULL"), nullable=True
    )
    scan_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="project"
    )  # single_file | multi_file | project | zip | git | watch_incremental
    profile: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    target_summary: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="queued", index=True
    )  # queued | running | completed | failed | cancelled | interrupted
    files_discovered: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    files_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    files_unsupported: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    info_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    languages_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    coverage_summary_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    scanners_used_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    limitations_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    project: Mapped["Project"] = relationship(back_populates="scans")
    configuration: Mapped["ScanConfiguration | None"] = relationship(back_populates="scans")
    job: Mapped["ScanJob | None"] = relationship(
        back_populates="scan", uselist=False, cascade=CASCADE_ALL
    )
    files: Mapped[list["ProjectFile"]] = relationship(
        back_populates="scan", cascade=CASCADE_ALL
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade=CASCADE_ALL
    )
    dependencies: Mapped[list["Dependency"]] = relationship(
        back_populates="scan", cascade=CASCADE_ALL
    )
    reports: Mapped[list["Report"]] = relationship(back_populates="scan")


class ScanJob(BaseModel):
    """Live background execution progress and cancellation tracking."""

    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    progress_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    current_file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    active_scanner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    files_remaining: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    worker_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    scan: Mapped["Scan"] = relationship(back_populates="job")
