"""Safe authorized Git repository ingestion with hook/protocol hardening."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from app.security.ingestion_guard import IngestionError, cleanup_staging_dir
from app.security.secret_masker import mask_text
from app.security.subprocess_guard import run_safe_command

_ALLOWED_REMOTE_SCHEMES = {"https", "http"}


def validate_git_source(source: str) -> tuple[str, str]:
    """Validate an authorized Git repository URL or local repository path.

    Returns a tuple of (normalized_source, source_kind ['remote' | 'local']).
    """
    cleaned = (source or "").strip()
    if not cleaned:
        raise IngestionError("Git repository URL or path cannot be empty")
    if cleaned.startswith("-") or "\x00" in cleaned:
        raise IngestionError("Invalid Git source parameter")
    if any(ch in cleaned for ch in ("\n", "\r")):
        raise IngestionError("Git source contains illegal control characters")

    parsed = urlparse(cleaned)
    if parsed.scheme and len(parsed.scheme) > 1:
        scheme = parsed.scheme.lower()
        if scheme not in _ALLOWED_REMOTE_SCHEMES:
            raise IngestionError(
                f"Unsupported Git URL scheme '{scheme}'. Only HTTPS/HTTP or local repo directories are allowed."
            )
        if not parsed.netloc:
            raise IngestionError("Git repository URL is missing host")
        if parsed.username or parsed.password:
            raise IngestionError(
                "Do not embed credentials in Git URLs; use an authorized local clone or unauthenticated public URL."
            )
        return cleaned, "remote"

    # Otherwise verify local git repository path
    local_path = Path(cleaned).expanduser().resolve()
    if not local_path.is_dir():
        raise IngestionError(f"Local Git path does not exist: {local_path}")
    if not (local_path / ".git").exists():
        raise IngestionError(f"Directory is not a Git repository (.git missing): {local_path}")
    return str(local_path), "local"


def clone_authorized_repo(
    source: str,
    dest_dir: Path,
    *,
    timeout: int = 90,
    branch: str | None = None,
) -> Path:
    """Shallow-clone an authorized Git repository without executing repo hooks."""
    normalized, kind = validate_git_source(source)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if dest_dir.exists():
        cleanup_staging_dir(dest_dir)

    argv: list[str] = [
        "git",
        "-c",
        "core.hooksPath=",
        "-c",
        "core.fsmonitor=false",
        "clone",
        "--single-branch",
    ]
    if kind == "remote":
        argv.extend(["--depth", "1"])
    if branch:
        cleaned_branch = branch.strip()
        if cleaned_branch.startswith("-") or any(c in cleaned_branch for c in (" ", "\n", "\r", "\x00")):
            raise IngestionError("Invalid Git branch name")
        argv.extend(["--branch", cleaned_branch])

    argv.extend(["--", normalized, str(dest_dir)])

    result = run_safe_command(
        argv,
        timeout=timeout,
        env_overrides={"GIT_TERMINAL_PROMPT": "0"},
    )
    if not result.ok:
        cleanup_staging_dir(dest_dir)
        detail = result.error or result.stderr or "Git clone failed"
        raise IngestionError(f"Failed to clone repository: {mask_text(detail)}")

    return dest_dir.resolve()
