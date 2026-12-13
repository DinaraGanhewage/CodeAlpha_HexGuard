"""Database bootstrap and idempotent default seed routines."""

from __future__ import annotations

import json
from typing import Iterable

from sqlalchemy import inspect

from app.extensions import db
from app.models.base import utc_now
from app.models.scanner import ScannerEngine
from app.models.user import User, UserPreference

_BUILTIN_VERSION = "0.1.0"
_PENDING_CHECK_MSG = "Pending availability check."
_ENGINE_TYPE_SAST = "sast"
_ENGINE_TYPE_DEPENDENCY = "dependency"

_LANG_PYTHON = "Python"
_LANG_DOCKERFILE = "Dockerfile"
_LANG_DOCKER_COMPOSE = "Docker Compose"
_LANG_KUBERNETES = "Kubernetes"
_LANG_TERRAFORM = "Terraform"
_LANG_CLOUDFORMATION = "CloudFormation"
_LANG_HELM = "Helm"

_IAC_CORE_LANGUAGES: tuple[str, ...] = (
    _LANG_DOCKERFILE,
    _LANG_DOCKER_COMPOSE,
    _LANG_KUBERNETES,
    _LANG_TERRAFORM,
    _LANG_CLOUDFORMATION,
    _LANG_HELM,
)

DEFAULT_ENGINES: tuple[dict, ...] = (
    {
        "name": "hexguard-builtin",
        "display_name": "HexGuard Built-in SAST",
        "engine_type": "builtin",
        "is_builtin": True,
        "is_available": True,
        "version": _BUILTIN_VERSION,
        "requires_network": False,
        "supported_languages": [
            _LANG_PYTHON,
            "JavaScript",
            "TypeScript",
            "JSX",
            "TSX",
            "Java",
            "C",
            "C++",
            "C#",
            "Go",
            "Rust",
            "Ruby",
            "PHP",
            "Kotlin",
            "Scala",
            "Swift",
            "Dart",
            "SQL",
            "HTML",
            "Bash",
            "Shell",
            "PowerShell",
            "Lua",
            "Solidity",
        ],
        "status_message": "Built-in deterministic AST and pattern analyzer active.",
    },
    {
        "name": "hexguard-secrets",
        "display_name": "HexGuard Built-in Secrets Engine",
        "engine_type": "secrets",
        "is_builtin": True,
        "is_available": True,
        "version": _BUILTIN_VERSION,
        "requires_network": False,
        "supported_languages": ["All Text & Config Files"],
        "status_message": "Built-in signature and entropy secrets scanner active.",
    },
    {
        "name": "hexguard-sca",
        "display_name": "HexGuard Manifest & SBOM Analyzer",
        "engine_type": _ENGINE_TYPE_DEPENDENCY,
        "is_builtin": True,
        "is_available": True,
        "version": _BUILTIN_VERSION,
        "requires_network": False,
        "supported_languages": ["Dependency Manifests & Lockfiles"],
        "status_message": "Built-in dependency manifest parser & SBOM generator active.",
    },
    {
        "name": "hexguard-config",
        "display_name": "HexGuard IaC & Config Analyzer",
        "engine_type": "config",
        "is_builtin": True,
        "is_available": True,
        "version": _BUILTIN_VERSION,
        "requires_network": False,
        "supported_languages": [
            *_IAC_CORE_LANGUAGES,
            "YAML",
            "JSON",
            "Environment",
            "Web Server Config",
        ],
        "status_message": "Built-in configuration and IaC policy analyzer active.",
    },
    {
        "name": "semgrep",
        "display_name": "Semgrep",
        "engine_type": _ENGINE_TYPE_SAST,
        "is_builtin": False,
        "is_available": False,
        "requires_network": False,
        "supported_languages": [
            _LANG_PYTHON,
            "JavaScript",
            "TypeScript",
            "JSX",
            "TSX",
            "Java",
            "C",
            "C++",
            "C#",
            "Go",
            "Rust",
            "Ruby",
            "PHP",
            "Kotlin",
            "Scala",
            "Swift",
            "Solidity",
            "YAML",
            "JSON",
            _LANG_DOCKERFILE,
            _LANG_TERRAFORM,
        ],
        "status_message": _PENDING_CHECK_MSG,
    },
    {
        "name": "bandit",
        "display_name": "Bandit",
        "engine_type": _ENGINE_TYPE_SAST,
        "is_builtin": False,
        "is_available": False,
        "requires_network": False,
        "supported_languages": [_LANG_PYTHON],
        "status_message": _PENDING_CHECK_MSG,
    },
    {
        "name": "gitleaks",
        "display_name": "Gitleaks",
        "engine_type": "secrets",
        "is_builtin": False,
        "is_available": False,
        "requires_network": False,
        "supported_languages": ["All Text & Config Files"],
        "status_message": _PENDING_CHECK_MSG,
    },
    {
        "name": "trivy",
        "display_name": "Trivy",
        "engine_type": _ENGINE_TYPE_DEPENDENCY,
        "is_builtin": False,
        "is_available": False,
        "requires_network": True,
        "supported_languages": [
            "Dependency Manifests & Lockfiles",
            *_IAC_CORE_LANGUAGES,
        ],
        "status_message": _PENDING_CHECK_MSG,
    },
    {
        "name": "pip-audit",
        "display_name": "pip-audit",
        "engine_type": _ENGINE_TYPE_DEPENDENCY,
        "is_builtin": False,
        "is_available": False,
        "requires_network": True,
        "supported_languages": ["Python Dependencies"],
        "status_message": _PENDING_CHECK_MSG,
    },
    {
        "name": "checkov",
        "display_name": "Checkov",
        "engine_type": "config",
        "is_builtin": False,
        "is_available": False,
        "requires_network": False,
        "supported_languages": list(_IAC_CORE_LANGUAGES),
        "status_message": _PENDING_CHECK_MSG,
    },
)


def seed_defaults(*, force_create_tables: bool = False) -> None:
    """Idempotently create default user, preferences, and scanner engine records."""
    inspector = inspect(db.engine)
    existing_tables: Iterable[str] = inspector.get_table_names()

    if force_create_tables and not existing_tables:
        db.create_all()
        existing_tables = inspect(db.engine).get_table_names()

    if "users" not in existing_tables or "scanner_engines" not in existing_tables:
        return

    reviewer = User.query.filter_by(username="reviewer").first()
    if reviewer is None:
        reviewer = User(
            username="reviewer",
            display_name="Security Reviewer",
            email="reviewer@hexguard.local",
            role="reviewer",
        )
        db.session.add(reviewer)
        db.session.flush()

    if reviewer.preference is None:
        db.session.add(
            UserPreference(
                user_id=reviewer.id,
                theme="dark",
                sidebar_collapsed=False,
                items_per_page=25,
                default_scan_profile="standard",
                enable_network_advisory=False,
            )
        )

    for entry in DEFAULT_ENGINES:
        engine = ScannerEngine.query.filter_by(name=entry["name"]).first()
        langs_json = json.dumps(entry["supported_languages"])
        if engine is None:
            engine = ScannerEngine(
                name=entry["name"],
                display_name=entry["display_name"],
                engine_type=entry["engine_type"],
                is_builtin=entry["is_builtin"],
                is_available=entry["is_available"],
                version=entry.get("version"),
                requires_network=entry["requires_network"],
                supported_languages_json=langs_json,
                status_message=entry["status_message"],
                last_checked_at=utc_now() if entry["is_builtin"] else None,
            )
            db.session.add(engine)
        else:
            engine.supported_languages_json = langs_json
            engine.requires_network = entry["requires_network"]

    db.session.commit()
