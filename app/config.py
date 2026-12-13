"""Centralized HexGuard configuration classes."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_sqlite_uri(filename: str = "hexguard.db") -> str:
    db_path = (BASE_DIR / "data" / filename).resolve()
    return f"sqlite:///{db_path.as_posix()}"


class BaseConfig:
    """Shared base configuration across web, CLI, and background tasks."""

    BASE_DIR: Path = BASE_DIR
    DATA_DIR: Path = BASE_DIR / "data"
    TEMP_STAGING_DIR: Path = DATA_DIR / "tmp"
    UPLOAD_DIR: Path = DATA_DIR / "uploads"
    REPO_CLONE_DIR: Path = DATA_DIR / "repos"
    REPORTS_DIR: Path = BASE_DIR / "reports"
    LOGS_DIR: Path = BASE_DIR / "logs"
    RULES_DIR: Path = BASE_DIR / "rules"

    SECRET_KEY: str = os.getenv("HEXGUARD_SECRET_KEY", "hexguard-local-dev-key-change-me")
    SQLALCHEMY_DATABASE_URI: str = os.getenv("DATABASE_URL", _default_sqlite_uri())
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False
    SQLALCHEMY_ENGINE_OPTIONS: dict = {"pool_pre_ping": True}

    HOST: str = os.getenv("HEXGUARD_HOST", "127.0.0.1")
    PORT: int = _int_env("HEXGUARD_PORT", 5000)
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"

    # Untrusted ingestion & archive safety limits
    MAX_CONTENT_LENGTH: int = _int_env("HEXGUARD_MAX_ARCHIVE_SIZE_BYTES", 50 * 1024 * 1024)
    MAX_FILE_SIZE_BYTES: int = _int_env("HEXGUARD_MAX_FILE_SIZE_BYTES", 10 * 1024 * 1024)
    MAX_ARCHIVE_SIZE_BYTES: int = _int_env("HEXGUARD_MAX_ARCHIVE_SIZE_BYTES", 50 * 1024 * 1024)
    MAX_EXTRACTED_SIZE_BYTES: int = _int_env("HEXGUARD_MAX_EXTRACTED_SIZE_BYTES", 150 * 1024 * 1024)
    MAX_EXTRACTED_FILES: int = _int_env("HEXGUARD_MAX_EXTRACTED_FILES", 5000)
    MAX_ZIP_RATIO: int = _int_env("HEXGUARD_MAX_ZIP_RATIO", 50)

    # Execution & concurrency controls
    SCAN_TIMEOUT_SECONDS: int = _int_env("HEXGUARD_SCAN_TIMEOUT_SECONDS", 120)
    TOOL_TIMEOUT_SECONDS: int = _int_env("HEXGUARD_TOOL_TIMEOUT_SECONDS", 60)
    MAX_WORKERS: int = _int_env("HEXGUARD_MAX_WORKERS", 4)

    # Privacy & network policy
    ENABLE_NETWORK_ADVISORY: bool = _bool_env("HEXGUARD_ENABLE_NETWORK_ADVISORY", False)
    SEND_CODE_TO_EXTERNAL_AI: bool = False

    DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
        ".git",
        ".svn",
        ".hg",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".terraform",
        ".idea",
        ".vscode",
    )

    DEFAULT_EXCLUDED_EXTENSIONS: tuple[str, ...] = (
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".obj",
        ".o",
        ".a",
        ".lib",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".war",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".db",
        ".sqlite",
        ".sqlite3",
    )


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG: bool = True


class ProductionConfig(BaseConfig):
    """Hardened local/server configuration."""

    DEBUG: bool = False


class TestingConfig(BaseConfig):
    """Isolated test configuration."""

    TESTING: bool = True
    DEBUG: bool = False
    SQLALCHEMY_DATABASE_URI: str = "sqlite:///:memory:"
    WTF_CSRF_ENABLED: bool = False


CONFIG_MAP: dict[str, type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(name: str | None = None) -> type[BaseConfig]:
    """Return configuration class matching environment name."""
    env_name = (name or os.getenv("HEXGUARD_ENV", "development")).strip().lower()
    return CONFIG_MAP.get(env_name, DevelopmentConfig)
