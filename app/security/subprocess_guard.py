"""Safe subprocess execution wrapper enforcing shell=False, timeouts, and output caps."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from app.security.secret_masker import mask_text


@dataclass(slots=True)
class CommandResult:
    """Structured result of a guarded subprocess execution."""

    command: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return not self.timed_out and self.error is None and self.returncode == 0


def run_safe_command(
    argv: Sequence[str],
    *,
    cwd: Path | str | None = None,
    timeout: int = 60,
    max_output_bytes: int = 4 * 1024 * 1024,
    env_overrides: Mapping[str, str] | None = None,
) -> CommandResult:
    """Execute an external command securely without shell interpolation."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
        raise ValueError("argv must be a non-empty sequence of string arguments")

    cmd_tuple = tuple(str(part) for part in argv)
    if any("\x00" in part for part in cmd_tuple):
        raise ValueError("Command arguments cannot contain null bytes")

    exec_env = os.environ.copy()
    if env_overrides:
        exec_env.update({str(k): str(v) for k, v in env_overrides.items()})

    resolved_cwd = str(Path(cwd).resolve()) if cwd is not None else None

    try:
        completed = subprocess.run(
            list(cmd_tuple),
            cwd=resolved_cwd,
            env=exec_env,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, int(timeout)),
        )
        stdout = (completed.stdout or "")[:max_output_bytes]
        stderr = mask_text((completed.stderr or "")[:max_output_bytes])
        return CommandResult(
            command=cmd_tuple,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
            error=None,
        )
    except subprocess.TimeoutExpired as exc:
        partial_out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        partial_err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return CommandResult(
            command=cmd_tuple,
            returncode=-1,
            stdout=partial_out[:max_output_bytes],
            stderr=mask_text(partial_err[:max_output_bytes]),
            timed_out=True,
            error=f"Command timed out after {timeout}s",
        )
    except FileNotFoundError:
        return CommandResult(
            command=cmd_tuple,
            returncode=-1,
            stdout="",
            stderr="",
            timed_out=False,
            error=f"Executable not found: {cmd_tuple[0]}",
        )
    except OSError as exc:
        return CommandResult(
            command=cmd_tuple,
            returncode=-1,
            stdout="",
            stderr="",
            timed_out=False,
            error=mask_text(str(exc)),
        )
