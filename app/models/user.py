"""User and UserPreference SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import BaseModel, new_uuid, utc_now

if TYPE_CHECKING:
    from app.models.manual_review import ManualReview


class User(BaseModel):
    """Application user / security reviewer identity."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uuid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, default=new_uuid)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str | None] = mapped_column(String(160), unique=True, nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="reviewer")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    preference: Mapped["UserPreference | None"] = relationship(
        back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    manual_reviews: Mapped[list["ManualReview"]] = relationship(back_populates="reviewer")


class UserPreference(BaseModel):
    """Persisted UI theme, dashboard layout, and notification preferences."""

    __tablename__ = "user_preferences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    theme: Mapped[str] = mapped_column(String(16), nullable=False, default="dark")  # dark | light | system
    sidebar_collapsed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    items_per_page: Mapped[int] = mapped_column(Integer, nullable=False, default=25)
    default_scan_profile: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    enable_network_advisory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    custom_preferences_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    user: Mapped["User"] = relationship(back_populates="preference")
