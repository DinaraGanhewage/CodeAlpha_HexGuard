"""Shared Flask extension instances."""

from __future__ import annotations

from flask_migrate import Migrate
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Typed SQLAlchemy 2.x declarative base for HexGuard models."""


db = SQLAlchemy(model_class=Base)
migrate = Migrate()
socketio = SocketIO(async_mode="threading", cors_allowed_origins=None)
