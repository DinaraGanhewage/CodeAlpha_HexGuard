"""Shared pytest fixtures for HexGuard test suites."""

from __future__ import annotations

from pathlib import Path
import pytest

from app import create_app
from app.extensions import db


@pytest.fixture()
def app(tmp_path: Path):
    """Create an isolated Flask application with temporary storage and in-memory DB."""
    test_app = create_app(
        config_name="testing",
        config_overrides={
            "TEMP_STAGING_DIR": tmp_path / "tmp",
            "UPLOAD_DIR": tmp_path / "uploads",
            "REPO_CLONE_DIR": tmp_path / "repos",
            "REPORTS_DIR": tmp_path / "reports",
            "LOGS_DIR": tmp_path / "logs",
        },
        auto_init_db=True,
    )
    with test_app.app_context():
        yield test_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    """Flask test client."""
    return app.test_client()
