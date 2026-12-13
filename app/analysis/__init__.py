"""HexGuard static analysis detection and normalization package."""

from app.analysis.file_detector import DiscoveredFile, discover_files, inspect_file, is_binary_file
from app.analysis.language_detector import (
    COVERAGE_FAILED,
    COVERAGE_FULL,
    COVERAGE_PARTIAL,
    COVERAGE_UNSUPPORTED,
    DetectionResult,
    detect_file_language,
    evaluate_file_coverage,
    list_supported_languages,
    summarize_project_languages,
)

__all__ = [
    "COVERAGE_FAILED",
    "COVERAGE_FULL",
    "COVERAGE_PARTIAL",
    "COVERAGE_UNSUPPORTED",
    "DetectionResult",
    "DiscoveredFile",
    "detect_file_language",
    "discover_files",
    "evaluate_file_coverage",
    "inspect_file",
    "is_binary_file",
    "list_supported_languages",
    "summarize_project_languages",
]
