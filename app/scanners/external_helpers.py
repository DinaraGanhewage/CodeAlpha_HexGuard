"""Shared utilities for optional external CLI scanner adapters."""

from __future__ import annotations

from pathlib import Path

from app.analysis.file_detector import DiscoveredFile
from app.analysis.language_detector import detect_file_language

_SEVERITY_ALIASES: dict[str, str] = {
    "CRITICAL": "Critical",
    "ERROR": "High",
    "HIGH": "High",
    "WARNING": "Medium",
    "MEDIUM": "Medium",
    "MODERATE": "Medium",
    "LOW": "Low",
    "INFO": "Informational",
    "INFORMATIONAL": "Informational",
    "NOTE": "Informational",
}

_CONFIDENCE_ALIASES: dict[str, str] = {
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}


def normalize_severity(raw: str | None, default: str = "Medium") -> str:
    """Normalize external tool severity strings to HexGuard canonical labels."""
    if not raw:
        return default
    return _SEVERITY_ALIASES.get(str(raw).strip().upper(), default)


def normalize_confidence(raw: str | None, default: str = "Medium") -> str:
    """Normalize external tool confidence strings."""
    if not raw:
        return default
    return _CONFIDENCE_ALIASES.get(str(raw).strip().upper(), default)


def to_relative_path(target_dir: Path, raw_path: str | None) -> str:
    """Convert an absolute or relative scanner file path into a normalized POSIX relative path."""
    if not raw_path:
        return "unknown"
    cleaned = str(raw_path).strip()
    try:
        p = Path(cleaned)
        if p.is_absolute():
            return p.resolve().relative_to(target_dir.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    return cleaned.replace("\\", "/").lstrip("./")


def build_language_lookup(files: list[DiscoveredFile] | tuple[DiscoveredFile, ...]) -> dict[str, str]:
    """Map relative POSIX paths to detected HexGuard language names."""
    mapping: dict[str, str] = {}
    for item in files:
        lang, _cat, _grp = detect_file_language(item)
        mapping[item.relative_path] = lang
    return mapping
