"""Shared database helpers, typed BaseModel, and timestamp utilities."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from flask_sqlalchemy.model import Model as _FSAModel

from app.extensions import Base, db

CASCADE_ALL = "all, delete-orphan"
ONDELETE_CASCADE = "CASCADE"
ONDELETE_SET_NULL = "SET NULL"

if TYPE_CHECKING:
    class BaseModel(Base, _FSAModel):
        """Typed declarative base exposing SQLAlchemy 2.x kwargs and Flask-SQLAlchemy query."""
else:
    BaseModel = db.Model


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Generate a compact hexadecimal UUID string."""
    return uuid.uuid4().hex
