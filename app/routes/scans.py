"""Security Scan Center and scan execution blueprint."""

from __future__ import annotations

import base64
import json
from pathlib import Path, PurePosixPath

from flask import Blueprint, current_app, jsonify, render_template, request

from app.analysis.language_detector import list_supported_languages
from app.security.ingestion_guard import IngestionError, validate_safe_relative_path
from app.services import project_service, rule_service, scan_service

scans_bp = Blueprint("scans", __name__)

_SCAN_CATEGORIES = (
    "Injection",
    "Web Security",
    "Authentication & Authorization",
    "Secrets",
    "Cryptography",
    "Insecure Coding",
    "Memory Safety",
    "Dependencies",
    "Configuration & IaC",
    "Smart Contracts",
)


def _sanitize_upload_path(raw_path: str) -> str:
    """Validate relative upload paths while preserving folder hierarchy and dotfiles."""
    safe_posix: PurePosixPath = validate_safe_relative_path(raw_path)
    cleaned_parts: list[str] = []
    for part in safe_posix.parts:
        clean = "".join(
            "_" if ch in '<>:"|?*' or ord(ch) < 32 else ch
            for ch in part.strip()
        )
        if not clean or clean in {".", ".."}:
            raise IngestionError(f"Unsafe uploaded path segment in '{raw_path}'")
        cleaned_parts.append(clean)
    return "/".join(cleaned_parts)


def _parse_relative_paths(form) -> list[str]:
    raw_json_paths = form.get("relative_paths_json")
    if raw_json_paths:
        try:
            parsed = json.loads(raw_json_paths)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except json.JSONDecodeError:
            return []
    return form.getlist("relative_paths")


def _collect_uploaded_streams(form) -> tuple[list[tuple[str, bytes]], str | None]:
    rel_list = _parse_relative_paths(form)
    streams: list[tuple[str, bytes]] = []
    for idx, file_storage in enumerate(request.files.getlist("files")):
        if not file_storage or not file_storage.filename:
            continue
        raw_rel = rel_list[idx] if idx < len(rel_list) and rel_list[idx] else file_storage.filename
        streams.append((_sanitize_upload_path(raw_rel), file_storage.read()))
    return streams, _infer_upload_project_name(streams)


def _infer_upload_project_name(streams: list[tuple[str, bytes]]) -> str | None:
    if not streams:
        return None
    first_parts = streams[0][0].split("/")
    return first_parts[0] if len(first_parts) > 1 else f"Upload - {first_parts[0]}"


def _collect_json_uploaded_streams(payload: dict) -> tuple[list[tuple[str, bytes]] | None, str | None]:
    raw_files = payload.get("uploaded_files")
    if not isinstance(raw_files, list) or not raw_files:
        return None, None
    streams: list[tuple[str, bytes]] = []
    for item in raw_files:
        if not isinstance(item, dict):
            continue
        safe_rel = _sanitize_upload_path(str(item.get("path") or ""))
        if item.get("content_b64") is not None:
            try:
                raw_bytes = base64.b64decode(str(item["content_b64"]), validate=True)
            except ValueError as exc:
                raise IngestionError(f"Invalid base64 payload for '{safe_rel}'") from exc
        else:
            raw_bytes = str(item.get("content") or "").encode("utf-8")
        streams.append((safe_rel, raw_bytes))
    return streams, _infer_upload_project_name(streams)


def _extract_json_scan_args(payload: dict) -> dict:
    source_type = str(payload.get("source_type") or "directory")
    project_name = payload.get("project_name") or None
    target_path = payload.get("target_path") or None
    uploaded_streams = None
    zip_path: Path | None = None
    if source_type == "upload":
        uploaded_streams, inferred_name = _collect_json_uploaded_streams(payload)
        project_name = project_name or inferred_name
    else:
        source_type, project_name, zip_path = _resolve_local_path_source(
            source_type, target_path, project_name
        )
    auto_lang = _parse_bool(payload.get("auto_detect_languages"), default=True)
    return {
        "project_id": int(payload["project_id"]) if payload.get("project_id") else None,
        "project_name": project_name,
        "source_type": source_type,
        "target_path": target_path,
        "uploaded_streams": uploaded_streams,
        "zip_bytes": None,
        "zip_path": zip_path,
        "git_url": payload.get("git_url") or None,
        "git_branch": payload.get("git_branch") or None,
        "profile": str(payload.get("profile") or "standard"),
        "background": _parse_bool(payload.get("background"), default=True),
        "auto_detect_languages": auto_lang,
        "selected_languages": _split_csv(payload.get("languages")) if not auto_lang else [],
        "vulnerability_categories": _split_csv(payload.get("categories")),
        "severity_filter": _split_csv(payload.get("severities")),
        "enabled_scanners": _split_csv(payload.get("scanners")),
        "enable_dependency_scan": _parse_bool(payload.get("enable_dependency_scan"), default=True),
        "enable_secret_scan": _parse_bool(payload.get("enable_secret_scan"), default=True),
        "enable_config_scan": _parse_bool(payload.get("enable_config_scan"), default=True),
        "enable_custom_rules": _parse_bool(payload.get("enable_custom_rules"), default=True),
        "excluded_dirs": _split_csv(payload.get("excluded_dirs")),
        "excluded_extensions": _split_csv(payload.get("excluded_extensions")),
    }


def _resolve_form_source(
    form, source_type: str, target_path: str | None, project_name: str | None
) -> tuple[str, list[tuple[str, bytes]] | None, bytes | None, str | None, Path | None]:
    if source_type == "upload":
        uploaded_streams, inferred_name = _collect_uploaded_streams(form)
        return source_type, uploaded_streams, None, project_name or inferred_name, None
    if source_type == "zip":
        zf = request.files.get("zip_file")
        if not zf or not zf.filename:
            raise IngestionError("No ZIP archive file was provided.")
        return source_type, None, zf.read(), project_name or Path(zf.filename).stem, None
    resolved_type, resolved_name, zip_path = _resolve_local_path_source(
        source_type, target_path, project_name
    )
    return resolved_type, None, None, resolved_name, zip_path


def _extract_form_scan_args(form) -> dict:
    raw_source = str(form.get("source_type") or "directory")
    target_path = form.get("target_path") or None
    source_type, uploaded_streams, zip_bytes, project_name, zip_path = _resolve_form_source(
        form, raw_source, target_path, form.get("project_name") or None
    )
    auto_lang = _parse_bool(form.get("auto_detect_languages"), default=True)
    return {
        "project_id": int(form["project_id"]) if form.get("project_id") else None,
        "project_name": project_name,
        "source_type": source_type,
        "target_path": target_path,
        "uploaded_streams": uploaded_streams,
        "zip_bytes": zip_bytes,
        "zip_path": zip_path,
        "git_url": form.get("git_url") or None,
        "git_branch": form.get("git_branch") or None,
        "profile": str(form.get("profile") or "standard"),
        "background": _parse_bool(form.get("background"), default=True),
        "auto_detect_languages": auto_lang,
        "selected_languages": form.getlist("languages") if not auto_lang else [],
        "vulnerability_categories": form.getlist("categories"),
        "severity_filter": form.getlist("severities"),
        "enabled_scanners": form.getlist("scanners"),
        "enable_dependency_scan": _parse_bool(form.get("enable_dependency_scan"), default=True),
        "enable_secret_scan": _parse_bool(form.get("enable_secret_scan"), default=True),
        "enable_config_scan": _parse_bool(form.get("enable_config_scan"), default=True),
        "enable_custom_rules": _parse_bool(form.get("enable_custom_rules"), default=True),
        "excluded_dirs": _split_csv(form.get("excluded_dirs")),
        "excluded_extensions": _split_csv(form.get("excluded_extensions")),
    }


def _resolve_local_path_source(
    source_type: str, target_path: str | None, project_name: str | None
) -> tuple[str, str | None, Path | None]:
    if source_type not in {"directory", "local_path"} or not target_path:
        return source_type, project_name, None
    candidate = Path(target_path).expanduser().resolve()
    if not candidate.is_file():
        return "directory", project_name, None
    if candidate.suffix.lower() == ".zip":
        return "zip", project_name or candidate.stem, candidate
    return "single_file", project_name or candidate.name, None


@scans_bp.get("/")
@scans_bp.get("/scans/new")
def new_scan_page():
    """Render the Security Scan Center page."""
    projects = project_service.list_projects()
    engines = rule_service.list_engine_statuses()
    languages = sorted({item["name"] for item in list_supported_languages() if item["category"] == "source"})
    return render_template(
        "new_scan.html",
        active_nav="new_scan",
        projects=projects,
        engines=engines,
        languages=languages,
        categories=_SCAN_CATEGORIES,
    )


def _parse_bool(val: object, default: bool = True) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _split_csv(val: object) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    return [part.strip() for part in str(val).split(",") if part.strip()]


@scans_bp.post("/api/scans")
def api_start_scan():
    """Launch a new security scan from files, ZIP, directory, project, or Git repo."""
    try:
        args = (
            _extract_json_scan_args(request.get_json(silent=True) or {})
            if request.is_json
            else _extract_form_scan_args(request.form)
        )
        scan = scan_service.launch_scan(**args)
    except (IngestionError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400

    return (
        jsonify(
            {
                "scan_id": scan.id,
                "scan_code": scan.scan_code,
                "project_id": scan.project_id,
                "status": scan.status,
                "progress_percent": scan.job.progress_percent if scan.job else 0,
                "total_findings": scan.total_findings,
            }
        ),
        202 if args["background"] else 201,
    )


@scans_bp.get("/api/scans/<int:scan_id>/status")
def api_scan_status(scan_id: int):
    """Return live progress and summary status of a scan job."""
    scan = scan_service.get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    job = scan.job
    default_pct = 100 if scan.status == "completed" else 0
    progress_pct = job.progress_percent if job else default_pct
    return jsonify(
        {
            "scan_id": scan.id,
            "scan_code": scan.scan_code,
            "project_id": scan.project_id,
            "status": scan.status,
            "progress_percent": progress_pct,
            "current_file": job.current_file if job else None,
            "active_scanner": job.active_scanner if job else None,
            "files_scanned": scan.files_scanned,
            "total_findings": scan.total_findings,
            "error_message": scan.error_message,
        }
    )


@scans_bp.post("/api/scans/<int:scan_id>/cancel")
def api_cancel_scan(scan_id: int):
    """Request cancellation of a running or queued scan."""
    ok = scan_service.cancel_scan(scan_id)
    if not ok:
        return jsonify({"error": "Scan job not found"}), 404
    return jsonify({"cancelled": True, "scan_id": scan_id})


@scans_bp.get("/api/filesystem/browse")
def api_browse_filesystem():
    """Safe local directory browser for selecting a project folder in New Scan."""
    raw = (request.args.get("path") or "").strip()
    default_root = Path(current_app.config["BASE_DIR"]).parent.resolve()
    target = Path(raw).expanduser().resolve() if raw else default_root
    if not target.exists() or not target.is_dir():
        target = default_root

    parent_path = str(target.parent) if target.parent != target and target.parent != target.parent.parent else None
    dirs: list[dict[str, str]] = []
    try:
        for entry in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_dir() and not entry.is_symlink() and not entry.name.startswith("."):
                dirs.append({"name": entry.name, "path": str(entry)})
    except OSError:
        pass

    return jsonify(
        {
            "current_path": str(target),
            "parent_path": parent_path,
            "directories": dirs[:80],
        }
    )
