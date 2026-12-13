"""High-level scan lifecycle service shared by Web Dashboard and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from flask import current_app

from app.extensions import db
from app.models.project import Project
from app.models.scan import Scan, ScanConfiguration, ScanJob
from app.security.git_ingestion import clone_authorized_repo
from app.security.ingestion_guard import (
    cleanup_staging_dir,
    create_staging_dir,
    safe_extract_zip,
    stage_file_streams,
    validate_directory_target,
)
from app.services.audit_service import record_audit_log
from app.services.project_service import get_or_create_project
from app.services.scan_orchestrator import execute_scan, scan_job_manager
from app.services.settings_service import get_user_preferences

_VALID_PROFILES = {"quick", "standard", "deep", "custom", "changed"}


def _next_scan_code() -> str:
    last_scan = Scan.query.order_by(Scan.id.desc()).first()
    next_num = (last_scan.id + 1) if last_scan else 1
    candidate = f"SCAN-{next_num:03d}"
    while Scan.query.filter_by(scan_code=candidate).first() is not None:
        next_num += 1
        candidate = f"SCAN-{next_num:03d}"
    return candidate


def prepare_scan_record(
    *,
    project_id: int,
    scan_type: str,
    profile: str,
    target_summary: str,
    **config_options: Any,
) -> Scan:
    """Create ScanConfiguration, Scan, and ScanJob records in queued state."""
    cleaned_profile = (profile or "standard").strip().lower()
    if cleaned_profile not in _VALID_PROFILES:
        cleaned_profile = "standard"

    default_dep_cfg = cleaned_profile != "quick"
    dep_opt = config_options.get("enable_dependency_scan")
    sec_opt = config_options.get("enable_secret_scan")
    cfg_opt = config_options.get("enable_config_scan")

    cfg = ScanConfiguration(
        name=f"{cleaned_profile.title()} Scan",
        profile=cleaned_profile,
        auto_detect_languages=bool(config_options.get("auto_detect_languages", True)),
        selected_languages_json=json.dumps(config_options.get("selected_languages") or []),
        vulnerability_categories_json=json.dumps(config_options.get("vulnerability_categories") or []),
        severity_filter_json=json.dumps(config_options.get("severity_filter") or []),
        enabled_scanners_json=json.dumps(config_options.get("enabled_scanners") or []),
        enable_dependency_scan=default_dep_cfg if dep_opt is None else bool(dep_opt),
        enable_secret_scan=True if sec_opt is None else bool(sec_opt),
        enable_config_scan=default_dep_cfg if cfg_opt is None else bool(cfg_opt),
        enable_custom_rules=bool(config_options.get("enable_custom_rules", True)),
        excluded_dirs_json=json.dumps(config_options.get("excluded_dirs") or []),
        excluded_extensions_json=json.dumps(config_options.get("excluded_extensions") or []),
    )
    db.session.add(cfg)
    db.session.flush()

    scan = Scan(
        scan_code=_next_scan_code(),
        project_id=project_id,
        configuration_id=cfg.id,
        scan_type=scan_type,
        profile=cleaned_profile,
        target_summary=target_summary[:512],
        status="queued",
    )
    db.session.add(scan)
    db.session.flush()

    db.session.add(ScanJob(scan_id=scan.id, state="queued", progress_percent=0))
    db.session.commit()

    record_audit_log(
        action="scan_started",
        entity_type="scan",
        entity_id=scan.scan_code,
        project_id=project_id,
        summary=f"Queued {scan.scan_code} ({scan_type}, profile={cleaned_profile})",
    )
    return scan


def _stage_local_target(source_type: str, target_path: str | Path | None) -> tuple[Path, bool, str]:
    if not target_path:
        raise ValueError("Target path is required.")
    resolved = Path(target_path).expanduser().resolve()
    if source_type == "single_file":
        if not resolved.is_file():
            raise ValueError(f"File does not exist: {resolved}")
        return resolved, False, resolved.name
    validated = validate_directory_target(resolved)
    return validated, False, str(validated)


def _stage_upload_target(
    tmp_base: Path, uploaded_streams: Iterable[tuple[str, bytes]] | None
) -> tuple[Path, bool, str]:
    streams = list(uploaded_streams or ())
    if not streams:
        raise ValueError("No files uploaded.")
    staging = create_staging_dir(tmp_base, prefix="upload_")
    stats = stage_file_streams(
        streams,
        staging,
        max_file_bytes=current_app.config["MAX_FILE_SIZE_BYTES"],
        max_total_bytes=current_app.config["MAX_ARCHIVE_SIZE_BYTES"],
    )
    return stats.root_dir, True, f"{stats.file_count} uploaded file(s)"


def _stage_zip_target(
    tmp_base: Path, zip_bytes: bytes | None, zip_path: Path | None
) -> tuple[Path, bool, str]:
    staging = create_staging_dir(tmp_base, prefix="zip_")
    temp_archive: Path | None = None
    archive_file = zip_path
    if archive_file is None:
        if not zip_bytes:
            raise ValueError("ZIP archive payload is empty.")
        temp_archive = staging.parent / f"{staging.name}.zip"
        temp_archive.write_bytes(zip_bytes)
        archive_file = temp_archive
    try:
        extract_dir = staging / "contents"
        stats = safe_extract_zip(
            archive_file,
            extract_dir,
            max_archive_bytes=current_app.config["MAX_ARCHIVE_SIZE_BYTES"],
            max_extracted_bytes=current_app.config["MAX_EXTRACTED_SIZE_BYTES"],
            max_files=current_app.config["MAX_EXTRACTED_FILES"],
            max_ratio=current_app.config["MAX_ZIP_RATIO"],
        )
        return stats.root_dir, True, f"ZIP archive ({stats.file_count} files)"
    finally:
        if temp_archive is not None and temp_archive.exists():
            temp_archive.unlink(missing_ok=True)


def _stage_git_target(
    tmp_base: Path, git_url: str | None, git_branch: str | None
) -> tuple[Path, bool, str]:
    if not git_url:
        raise ValueError("Git repository URL or path is required.")
    staging = create_staging_dir(tmp_base, prefix="git_")
    cloned = clone_authorized_repo(
        git_url,
        staging / "repo",
        timeout=current_app.config["SCAN_TIMEOUT_SECONDS"],
        branch=git_branch,
    )
    return cloned, True, f"Git repo ({git_url})"


def stage_target_for_scan(
    *,
    source_type: str,
    target_path: str | Path | None = None,
    uploaded_streams: Iterable[tuple[str, bytes]] | None = None,
    zip_bytes: bytes | None = None,
    zip_path: Path | None = None,
    git_url: str | None = None,
    git_branch: str | None = None,
) -> tuple[Path, bool, str]:
    """Validate and prepare a scan target safely, returning (path_to_scan, cleanup_flag, summary)."""
    tmp_base: Path = current_app.config["TEMP_STAGING_DIR"]
    if source_type in {"directory", "project", "single_file"}:
        return _stage_local_target(source_type, target_path)
    if source_type == "upload":
        return _stage_upload_target(tmp_base, uploaded_streams)
    if source_type == "zip":
        return _stage_zip_target(tmp_base, zip_bytes, zip_path)
    if source_type == "git":
        return _stage_git_target(tmp_base, git_url, git_branch)
    raise ValueError(f"Unsupported source_type '{source_type}'")


def _resolve_scan_type(source_type: str) -> str:
    if source_type == "single_file":
        return "single_file"
    if source_type == "upload":
        return "multi_file"
    return source_type


def _resolve_scan_project(
    *,
    project_id: int | None,
    project_name: str | None,
    source_type: str,
    target_path: str | Path | None,
    git_url: str | None,
    staged_path: Path,
    cleanup_flag: bool,
) -> Project:
    if project_id is not None:
        project = db.session.get(Project, project_id)
        if project is None:
            if cleanup_flag:
                cleanup_staging_dir(staged_path)
            raise ValueError(f"Project {project_id} not found.")
        return project

    inferred_name = (
        project_name
        or (Path(target_path).name if target_path else None)
        or (git_url.rstrip("/").split("/")[-1].removesuffix(".git") if git_url else None)
        or "Uploaded Audit"
    )
    loc = str(staged_path) if not cleanup_flag else (git_url or None)
    return get_or_create_project(
        name=inferred_name,
        source_type=source_type,
        source_location=loc,
    )


def launch_scan(
    *,
    project_id: int | None = None,
    project_name: str | None = None,
    source_type: str = "directory",
    target_path: str | Path | None = None,
    uploaded_streams: Iterable[tuple[str, bytes]] | None = None,
    zip_bytes: bytes | None = None,
    zip_path: Path | None = None,
    git_url: str | None = None,
    git_branch: str | None = None,
    profile: str = "standard",
    background: bool = True,
    **config_kwargs: Any,
) -> Scan:
    """Resolve project, validate/stage target safely, and execute scan sync or async."""
    staged_path, cleanup_flag, summary = stage_target_for_scan(
        source_type=source_type,
        target_path=target_path,
        uploaded_streams=uploaded_streams,
        zip_bytes=zip_bytes,
        zip_path=zip_path,
        git_url=git_url,
        git_branch=git_branch,
    )
    project = _resolve_scan_project(
        project_id=project_id,
        project_name=project_name,
        source_type=source_type,
        target_path=target_path,
        git_url=git_url,
        staged_path=staged_path,
        cleanup_flag=cleanup_flag,
    )
    scan = prepare_scan_record(
        project_id=project.id,
        scan_type=_resolve_scan_type(source_type),
        profile=profile,
        target_summary=summary,
        **config_kwargs,
    )

    pref = get_user_preferences()
    net_advisory = bool(
        current_app.config.get("ENABLE_NETWORK_ADVISORY", False) or pref.enable_network_advisory
    )

    if background:
        app_obj = current_app._get_current_object()  # type: ignore[attr-defined]
        scan_job_manager.submit(
            app_obj,
            scan.id,
            staged_path,
            cleanup_target=cleanup_flag,
            enable_network_advisory=net_advisory,
        )
        return scan

    return execute_scan(
        scan.id,
        staged_path,
        cleanup_target=cleanup_flag,
        enable_network_advisory=net_advisory,
    )


def cancel_scan(scan_id: int) -> bool:
    """Request cancellation of a running or queued scan."""
    return scan_job_manager.cancel(scan_id)


def get_scan(scan_id: int) -> Scan | None:
    """Fetch scan record by numeric ID."""
    return db.session.get(Scan, scan_id)


def get_scan_by_code(scan_code: str) -> Scan | None:
    """Fetch scan record by SCAN-XXX code."""
    return Scan.query.filter_by(scan_code=scan_code.upper().strip()).first()
