"""HexGuard security perimeter package."""

from app.security.git_ingestion import clone_authorized_repo, validate_git_source
from app.security.ingestion_guard import (
    FileSizeLimitError,
    IngestionError,
    IngestionStats,
    UnsafeArchiveError,
    cleanup_staging_dir,
    create_staging_dir,
    managed_staging_dir,
    safe_extract_zip,
    stage_file_streams,
    validate_directory_target,
    validate_safe_relative_path,
)
from app.security.secret_masker import SecretMaskingFilter, mask_secret_value, mask_text, sanitize_mapping
from app.security.subprocess_guard import CommandResult, run_safe_command

__all__ = [
    "CommandResult",
    "FileSizeLimitError",
    "IngestionError",
    "IngestionStats",
    "SecretMaskingFilter",
    "UnsafeArchiveError",
    "cleanup_staging_dir",
    "clone_authorized_repo",
    "create_staging_dir",
    "managed_staging_dir",
    "mask_secret_value",
    "mask_text",
    "run_safe_command",
    "safe_extract_zip",
    "sanitize_mapping",
    "stage_file_streams",
    "validate_directory_target",
    "validate_git_source",
    "validate_safe_relative_path",
]
