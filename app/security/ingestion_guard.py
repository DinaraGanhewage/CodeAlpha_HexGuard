"""Untrusted input validation, safe archive extraction, and temp staging lifecycle."""

from __future__ import annotations

import os
import shutil
import stat
import uuid
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator


class IngestionError(Exception):
    """Base error for untrusted file, directory, or archive ingestion."""


class UnsafeArchiveError(IngestionError):
    """Raised when an archive contains Zip Slip, symlinks, bombs, or corruption."""


class FileSizeLimitError(IngestionError):
    """Raised when an uploaded file or archive exceeds configured byte/count caps."""


@dataclass(slots=True)
class IngestionStats:
    """Summary of staged files from an untrusted upload or archive."""

    root_dir: Path
    file_count: int
    total_bytes: int


def validate_safe_relative_path(raw_path: str) -> PurePosixPath:
    """Validate that a user-supplied or archive member path is strictly relative and safe."""
    if not raw_path or "\x00" in raw_path:
        raise UnsafeArchiveError("Empty or null-byte path rejected")

    normalized = raw_path.replace("\\", "/").strip()
    if normalized.startswith("/") or normalized.startswith("\\"):
        raise UnsafeArchiveError(f"Absolute path rejected: {raw_path}")

    # Reject Windows drive letters like C:foo or C:/foo
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise UnsafeArchiveError(f"Drive-prefixed path rejected: {raw_path}")

    pure = PurePosixPath(normalized)
    if any(part in ("..", "") for part in pure.parts if part != "."):
        if ".." in pure.parts:
            raise UnsafeArchiveError(f"Path traversal sequence rejected: {raw_path}")

    cleaned_parts = [part for part in pure.parts if part not in ("", ".")]
    if not cleaned_parts:
        raise UnsafeArchiveError(f"Invalid empty relative path: {raw_path}")

    return PurePosixPath(*cleaned_parts)


def create_staging_dir(base_tmp_dir: Path, prefix: str = "scan_") -> Path:
    """Create an isolated unique temporary workspace directory."""
    base_tmp_dir.mkdir(parents=True, exist_ok=True)
    target = base_tmp_dir / f"{prefix}{uuid.uuid4().hex[:12]}"
    target.mkdir(parents=True, exist_ok=False)
    return target


def cleanup_staging_dir(path: Path | None) -> None:
    """Safely remove a temporary staging directory, handling read-only files on Windows."""
    if path is None or not path.exists():
        return

    def _on_rm_error(func, target_path, _exc_info):
        try:
            os.chmod(target_path, stat.S_IWRITE)
            func(target_path)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_rm_error)


@contextmanager
def managed_staging_dir(base_tmp_dir: Path, prefix: str = "scan_") -> Iterator[Path]:
    """Context manager guaranteeing temporary staging cleanup on exit."""
    staging = create_staging_dir(base_tmp_dir, prefix=prefix)
    try:
        yield staging
    finally:
        cleanup_staging_dir(staging)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == 0o120000


def safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_archive_bytes: int = 50 * 1024 * 1024,
    max_extracted_bytes: int = 150 * 1024 * 1024,
    max_files: int = 5000,
    max_ratio: int = 50,
) -> IngestionStats:
    """Validate and safely extract a ZIP archive with Zip Slip and ZIP bomb defenses."""
    if not archive_path.is_file():
        raise IngestionError(f"Archive file does not exist: {archive_path}")

    archive_size = archive_path.stat().st_size
    if archive_size == 0:
        raise UnsafeArchiveError("Archive file is empty")
    if archive_size > max_archive_bytes:
        raise FileSizeLimitError(
            f"Archive size ({archive_size} bytes) exceeds limit ({max_archive_bytes} bytes)"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            file_entries = [info for info in infos if not info.is_dir()]
            if len(file_entries) > max_files:
                raise FileSizeLimitError(
                    f"Archive contains {len(file_entries)} files, exceeding limit of {max_files}"
                )

            declared_total = 0
            for info in infos:
                if info.flag_bits & 0x1:
                    raise UnsafeArchiveError("Encrypted ZIP archives are not supported")
                if _is_zip_symlink(info):
                    raise UnsafeArchiveError(f"Symlink entry rejected: {info.filename}")

                # Directories can end with '/'; validate cleaned path
                raw_name = info.filename.rstrip("/")
                if not raw_name:
                    continue
                safe_rel = validate_safe_relative_path(raw_name)
                candidate = (resolved_dest / Path(*safe_rel.parts)).resolve()
                if not candidate.is_relative_to(resolved_dest):
                    raise UnsafeArchiveError(f"Zip Slip traversal blocked: {info.filename}")

                if info.is_dir():
                    continue

                if info.file_size < 0:
                    raise UnsafeArchiveError(f"Negative entry size rejected: {info.filename}")

                declared_total += info.file_size
                if declared_total > max_extracted_bytes:
                    raise FileSizeLimitError(
                        f"Archive uncompressed size exceeds limit ({max_extracted_bytes} bytes)"
                    )

                if info.compress_size > 0 and info.file_size > 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > max_ratio:
                        raise UnsafeArchiveError(
                            f"Suspicious compression ratio ({ratio:.1f}x) in {info.filename}"
                        )

            actual_total = 0
            extracted_count = 0
            chunk_size = 64 * 1024

            for info in file_entries:
                safe_rel = validate_safe_relative_path(info.filename)
                target_file = (resolved_dest / Path(*safe_rel.parts)).resolve()
                if not target_file.is_relative_to(resolved_dest):
                    raise UnsafeArchiveError(f"Zip Slip traversal blocked: {info.filename}")
                target_file.parent.mkdir(parents=True, exist_ok=True)

                with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                    entry_written = 0
                    while True:
                        chunk = src.read(chunk_size)
                        if not chunk:
                            break
                        entry_written += len(chunk)
                        actual_total += len(chunk)
                        if actual_total > max_extracted_bytes:
                            raise FileSizeLimitError(
                                f"Extracted archive bytes exceeded limit ({max_extracted_bytes} bytes)"
                            )
                        if info.compress_size > 0 and entry_written > max(1024 * 1024, info.compress_size * max_ratio):
                            raise UnsafeArchiveError(
                                f"Decompression bomb detected while reading {info.filename}"
                            )
                        dst.write(chunk)
                extracted_count += 1

            return IngestionStats(
                root_dir=resolved_dest,
                file_count=extracted_count,
                total_bytes=actual_total,
            )
    except zipfile.BadZipFile as exc:
        cleanup_staging_dir(dest_dir)
        raise UnsafeArchiveError(f"Corrupted or invalid ZIP archive: {exc}") from exc
    except IngestionError:
        cleanup_staging_dir(dest_dir)
        raise


def stage_file_streams(
    files: Iterable[tuple[str, bytes]],
    dest_dir: Path,
    *,
    max_file_bytes: int = 10 * 1024 * 1024,
    max_total_bytes: int = 50 * 1024 * 1024,
    max_files: int = 1000,
) -> IngestionStats:
    """Safely persist in-memory/uploaded file payloads into an isolated staging directory."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    try:
        for rel_name, payload in files:
            file_count += 1
            if file_count > max_files:
                raise FileSizeLimitError(f"Too many uploaded files (limit: {max_files})")
            size = len(payload)
            if size > max_file_bytes:
                raise FileSizeLimitError(
                    f"File '{rel_name}' ({size} bytes) exceeds max file limit ({max_file_bytes} bytes)"
                )
            total_bytes += size
            if total_bytes > max_total_bytes:
                raise FileSizeLimitError(
                    f"Total uploaded bytes ({total_bytes}) exceed limit ({max_total_bytes} bytes)"
                )

            safe_rel = validate_safe_relative_path(rel_name)
            target = (resolved_dest / Path(*safe_rel.parts)).resolve()
            if not target.is_relative_to(resolved_dest):
                raise UnsafeArchiveError(f"Unsafe upload path rejected: {rel_name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)

        return IngestionStats(
            root_dir=resolved_dest,
            file_count=file_count,
            total_bytes=total_bytes,
        )
    except IngestionError:
        cleanup_staging_dir(dest_dir)
        raise


def validate_directory_target(directory: str | Path) -> Path:
    """Validate that a local directory target exists and is not a drive/filesystem root."""
    if not str(directory).strip():
        raise IngestionError("Directory path cannot be empty")
    candidate = Path(directory).expanduser().resolve()
    if not candidate.exists():
        raise IngestionError(f"Directory does not exist: {candidate}")
    if not candidate.is_dir():
        raise IngestionError(f"Target path is not a directory: {candidate}")
    # Prevent scanning an entire OS root drive
    if candidate == candidate.parent:
        raise IngestionError(f"Refusing to scan filesystem root directory: {candidate}")
    return candidate
