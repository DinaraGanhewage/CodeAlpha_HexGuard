"""File discovery, binary detection, hashing, and safe filesystem walking."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from app.config import BaseConfig

_BINARY_MAGIC_SIGNATURES: tuple[bytes, ...] = (
    b"\x7fELF",          # ELF executable/library
    b"MZ",               # Windows PE/DLL/EXE
    b"\xfe\xed\xfa\xce", # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf", # Mach-O 64-bit
    b"\xca\xfe\xba\xbe", # Mach-O fat / Java class
    b"PK\x03\x04",       # ZIP / JAR / DOCX
    b"\x1f\x8b\x08",     # GZIP
    b"%PDF-",            # PDF
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",     # JPEG
    b"GIF87a",
    b"GIF89a",
    b"SQLite format 3\x00",
)


@dataclass(slots=True)
class DiscoveredFile:
    """Metadata for a single file discovered during target inspection."""

    absolute_path: Path
    relative_path: str
    filename: str
    extension: str
    size_bytes: int
    is_binary: bool
    is_oversized: bool
    line_count: int
    sha256: str | None
    sample_text: str
    error: str | None = None


def is_binary_file(file_path: Path, sample_bytes: bytes | None = None) -> bool:
    """Determine whether a file is binary via extension, magic headers, and byte inspection."""
    ext = file_path.suffix.lower()
    if ext in BaseConfig.DEFAULT_EXCLUDED_EXTENSIONS:
        return True

    try:
        if sample_bytes is None:
            with open(file_path, "rb") as fh:
                sample_bytes = fh.read(8192)
    except OSError:
        return True

    if not sample_bytes:
        return False

    for magic in _BINARY_MAGIC_SIGNATURES:
        if sample_bytes.startswith(magic):
            return True

    # Null byte in non-UTF16 text strongly indicates binary payload
    if b"\x00" in sample_bytes:
        return True

    try:
        sample_bytes.decode("utf-8")
        return False
    except UnicodeDecodeError:
        # Check Latin-1 control char density
        control_chars = sum(1 for b in sample_bytes if b < 9 or (13 < b < 32))
        return (control_chars / len(sample_bytes)) > 0.10


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_file(
    file_path: Path,
    root_dir: Path,
    *,
    max_file_bytes: int = BaseConfig.MAX_FILE_SIZE_BYTES,
) -> DiscoveredFile:
    """Inspect a single file safely without executing it."""
    resolved_file = file_path.resolve()
    resolved_root = root_dir.resolve()
    try:
        rel_path = resolved_file.relative_to(resolved_root).as_posix()
    except ValueError:
        rel_path = resolved_file.name

    filename = resolved_file.name
    extension = resolved_file.suffix.lower()

    try:
        stat_info = resolved_file.stat()
    except OSError as exc:
        return DiscoveredFile(
            absolute_path=resolved_file,
            relative_path=rel_path,
            filename=filename,
            extension=extension,
            size_bytes=0,
            is_binary=True,
            is_oversized=False,
            line_count=0,
            sha256=None,
            sample_text="",
            error=str(exc),
        )

    size_bytes = stat_info.st_size
    if size_bytes > max_file_bytes:
        return DiscoveredFile(
            absolute_path=resolved_file,
            relative_path=rel_path,
            filename=filename,
            extension=extension,
            size_bytes=size_bytes,
            is_binary=False,
            is_oversized=True,
            line_count=0,
            sha256=None,
            sample_text="",
            error=f"File exceeds size limit ({size_bytes} > {max_file_bytes} bytes)",
        )

    try:
        with open(resolved_file, "rb") as fh:
            head_bytes = fh.read(8192)
    except OSError as exc:
        return DiscoveredFile(
            absolute_path=resolved_file,
            relative_path=rel_path,
            filename=filename,
            extension=extension,
            size_bytes=size_bytes,
            is_binary=True,
            is_oversized=False,
            line_count=0,
            sha256=None,
            sample_text="",
            error=str(exc),
        )

    binary = is_binary_file(resolved_file, sample_bytes=head_bytes)
    sha256 = _compute_sha256(resolved_file)

    if binary:
        return DiscoveredFile(
            absolute_path=resolved_file,
            relative_path=rel_path,
            filename=filename,
            extension=extension,
            size_bytes=size_bytes,
            is_binary=True,
            is_oversized=False,
            line_count=0,
            sha256=sha256,
            sample_text="",
        )

    sample_text = head_bytes.decode("utf-8", errors="replace")
    try:
        with open(resolved_file, "r", encoding="utf-8", errors="replace") as fh:
            line_count = sum(1 for _ in fh)
    except OSError:
        line_count = sample_text.count("\n") + (1 if sample_text else 0)

    return DiscoveredFile(
        absolute_path=resolved_file,
        relative_path=rel_path,
        filename=filename,
        extension=extension,
        size_bytes=size_bytes,
        is_binary=False,
        is_oversized=False,
        line_count=line_count,
        sha256=sha256,
        sample_text=sample_text,
    )


def discover_files(
    target_path: Path,
    *,
    excluded_dirs: Iterable[str] = BaseConfig.DEFAULT_EXCLUDED_DIRS,
    excluded_extensions: Iterable[str] = (),
    max_file_bytes: int = BaseConfig.MAX_FILE_SIZE_BYTES,
    max_files: int = BaseConfig.MAX_EXTRACTED_FILES,
) -> list[DiscoveredFile]:
    """Walk a file or directory safely, skipping symlinks and excluded paths."""
    resolved_target = target_path.resolve()
    if resolved_target.is_file():
        return [
            inspect_file(resolved_target, resolved_target.parent, max_file_bytes=max_file_bytes)
        ]

    if not resolved_target.is_dir():
        return []

    dir_ignores = {d.strip().lower() for d in excluded_dirs if d.strip()}
    ext_ignores = {
        (e if e.startswith(".") else f".{e}").lower()
        for e in excluded_extensions
        if e.strip()
    }

    discovered: list[DiscoveredFile] = []
    for current_root, dirs, files in os.walk(resolved_target, followlinks=False):
        # Prune ignored directories and symlinks in-place
        dirs[:] = sorted(
            d
            for d in dirs
            if d.lower() not in dir_ignores and not (Path(current_root) / d).is_symlink()
        )
        for fname in sorted(files):
            if len(discovered) >= max_files:
                return discovered
            fpath = Path(current_root) / fname
            if fpath.is_symlink():
                continue
            if fpath.suffix.lower() in ext_ignores:
                continue
            discovered.append(
                inspect_file(fpath, resolved_target, max_file_bytes=max_file_bytes)
            )

    return discovered
