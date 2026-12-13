"""Phase 2 verification: Untrusted input security, Zip Slip/bomb guards, Git ingestion, and masking."""

from __future__ import annotations

import logging
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from app.security import (
    FileSizeLimitError,
    IngestionError,
    SecretMaskingFilter,
    UnsafeArchiveError,
    clone_authorized_repo,
    mask_secret_value,
    mask_text,
    run_safe_command,
    safe_extract_zip,
    sanitize_mapping,
    stage_file_streams,
    validate_directory_target,
    validate_git_source,
)


def test_secret_masking_and_log_filter():
    raw_snippet = (
        'DATABASE_URL = "postgres://admin:SuperSecretPass123@db.internal:5432/prod"\n'
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        'GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n'
        'password = "my_secret_password"\n'
    )
    masked = mask_text(raw_snippet)
    assert "SuperSecretPass123" not in masked
    assert "AKIAIOSFODNN7EXAMPLE" not in masked
    assert "ghp_1234567890" not in masked
    assert "my_secret_password" not in masked

    assert mask_secret_value("short") == "****"
    long_masked = mask_secret_value("AKIAIOSFODNN7EXAMPLE")
    assert "IOSFODNN7EX" not in long_masked
    assert "****" in long_masked

    sanitized = sanitize_mapping({"user": "alice", "api_key": "secret-xyz", "nested": {"jwt_secret": "abc"}})
    assert sanitized["user"] == "alice"
    assert sanitized["api_key"] == "****"
    assert sanitized["nested"]["jwt_secret"] == "****"

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='Connecting with password = "topsecretvalue"',
        args=(),
        exc_info=None,
    )
    SecretMaskingFilter().filter(record)
    assert "topsecretvalue" not in record.msg


def test_subprocess_guard_enforces_safety_and_timeouts():
    res = run_safe_command([sys.executable, "-c", "print('hexguard-ok')"], timeout=5)
    assert res.ok
    assert "hexguard-ok" in res.stdout

    missing = run_safe_command(["nonexistent_hexguard_binary_12345"], timeout=5)
    assert not missing.ok
    assert "not found" in (missing.error or "").lower()

    timed_out = run_safe_command([sys.executable, "-c", "import time; time.sleep(3)"], timeout=1)
    assert timed_out.timed_out
    assert not timed_out.ok

    with pytest.raises(ValueError):
        run_safe_command("echo unsafe-string-command")  # type: ignore[arg-type]


def test_safe_zip_extraction_and_zip_slip_blocking(tmp_path: Path):
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("src/app.py", "print('ok')\n")
        zf.writestr("README.md", "# Demo\n")

    dest = tmp_path / "extract_ok"
    stats = safe_extract_zip(good_zip, dest)
    assert stats.file_count == 2
    assert (dest / "src" / "app.py").is_file()

    # Zip Slip path traversal attack
    evil_zip = tmp_path / "evil_slip.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")

    slip_dest = tmp_path / "extract_slip"
    with pytest.raises(UnsafeArchiveError):
        safe_extract_zip(evil_zip, slip_dest)
    assert not (tmp_path / "outside.txt").exists()
    assert not slip_dest.exists()

    # Corrupted archive
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"not a valid zip file at all")
    with pytest.raises(UnsafeArchiveError):
        safe_extract_zip(bad_zip, tmp_path / "extract_bad")


def test_zip_bomb_and_upload_limits(tmp_path: Path):
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Highly compressible 2MB zero payload triggers tight max_ratio / max_extracted_bytes
        zf.writestr("zeros.txt", b"0" * (2 * 1024 * 1024))

    with pytest.raises((UnsafeArchiveError, FileSizeLimitError)):
        safe_extract_zip(bomb_zip, tmp_path / "bomb_out", max_ratio=20)

    # Upload stream validation
    with pytest.raises(FileSizeLimitError):
        stage_file_streams([("big.py", b"x" * 2048)], tmp_path / "up1", max_file_bytes=1024)

    with pytest.raises(UnsafeArchiveError):
        stage_file_streams([("../escape.py", b"print(1)")], tmp_path / "up2")


def test_directory_and_git_validation(tmp_path: Path):
    with pytest.raises(IngestionError):
        validate_directory_target(tmp_path / "missing_dir")

    # Root drive check
    with pytest.raises(IngestionError):
        validate_directory_target(Path(tmp_path.anchor))

    # Reject embedded credentials, unsafe schemes, and flag injection
    with pytest.raises(IngestionError):
        validate_git_source("https://user:secretpass@github.com/org/repo.git")
    with pytest.raises(IngestionError):
        validate_git_source("ext::sh -c whoami")
    with pytest.raises(IngestionError):
        validate_git_source("--upload-pack=evil")

    # Create a real local git repository and shallow-clone it safely
    origin_repo = tmp_path / "origin_repo"
    origin_repo.mkdir()
    (origin_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=origin_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@hexguard.local"], cwd=origin_repo, check=True)
    subprocess.run(["git", "config", "user.name", "HexGuard Test"], cwd=origin_repo, check=True)
    subprocess.run(["git", "add", "app.py"], cwd=origin_repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=origin_repo, check=True, capture_output=True)

    cloned = clone_authorized_repo(str(origin_repo), tmp_path / "cloned_repo")
    assert (cloned / "app.py").is_file()
