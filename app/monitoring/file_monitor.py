"""Watchdog directory observer with debouncing, exclusions, and Pause/Resume/Stop controls."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from flask import Flask
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.config import BaseConfig
from app.extensions import db
from app.models.base import utc_now
from app.models.scan import Scan
from app.monitoring.event_manager import (
    emit_monitor_event,
    ensure_watch_scan,
    process_incremental_file_event,
)
from app.security.ingestion_guard import validate_directory_target


def _is_ignored_path(path: Path, watch_root: Path) -> bool:
    try:
        rel_parts = path.resolve().relative_to(watch_root.resolve()).parts
    except ValueError:
        return True
    ignored_dirs = {d.lower() for d in BaseConfig.DEFAULT_EXCLUDED_DIRS}
    if any(part.lower() in ignored_dirs for part in rel_parts[:-1]):
        return True
    if path.suffix.lower() in BaseConfig.DEFAULT_EXCLUDED_EXTENSIONS:
        return True
    return False


@dataclass(slots=True)
class MonitorSessionState:
    """Live telemetry snapshot for the active Watchdog monitoring session."""

    project_id: int | None = None
    directory: str | None = None
    watch_scan_id: int | None = None
    state: str = "idle"  # idle | monitoring | paused | stopped
    current_file: str | None = None
    active_scanner: str | None = None
    files_scanned: int = 0
    files_remaining: int = 0
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
    )
    recent_events: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=40))
    recent_findings: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=40))


class _DebouncedEventHandler(FileSystemEventHandler):
    """Watchdog event handler coalescing rapid saves per file path."""

    def __init__(self, manager: "LiveMonitorManager") -> None:
        super().__init__()
        self._manager = manager

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._manager.schedule_file_event(Path(str(event.src_path)), "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._manager.schedule_file_event(Path(str(event.src_path)), "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._manager.schedule_file_event(Path(str(event.src_path)), "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._manager.schedule_file_event(Path(str(event.src_path)), "deleted")
            dest = getattr(event, "dest_path", None)
            if dest:
                self._manager.schedule_file_event(Path(str(dest)), "created")


class LiveMonitorManager:
    """Thread-safe controller for real-time Watchdog directory analysis."""

    def __init__(self, debounce_seconds: float = 0.45) -> None:
        self._lock = threading.Lock()
        self._debounce_seconds = debounce_seconds
        self._timers: dict[str, threading.Timer] = {}
        self._observer: Any = None
        self._app: Flask | None = None
        self._session = MonitorSessionState()

    def start(self, app: Flask, project_id: int, directory: str | Path) -> dict[str, Any]:
        """Start monitoring a validated directory for a project."""
        validated_dir = validate_directory_target(directory)
        self.stop()

        with app.app_context():
            watch_scan_id = ensure_watch_scan(project_id, validated_dir)

        observer = Observer()
        handler = _DebouncedEventHandler(self)
        observer.schedule(handler, str(validated_dir), recursive=True)
        observer.start()

        with self._lock:
            self._app = app
            self._observer = observer
            self._session = MonitorSessionState(
                project_id=project_id,
                directory=str(validated_dir),
                watch_scan_id=watch_scan_id,
                state="monitoring",
            )

        status = self.get_status()
        emit_monitor_event("monitor_status", status)
        return status

    def pause(self) -> dict[str, Any]:
        with self._lock:
            if self._session.state == "monitoring":
                self._session.state = "paused"
            self._cancel_pending_timers()
        status = self.get_status()
        emit_monitor_event("monitor_status", status)
        return status

    def resume(self) -> dict[str, Any]:
        with self._lock:
            if self._session.state == "paused":
                self._session.state = "monitoring"
        status = self.get_status()
        emit_monitor_event("monitor_status", status)
        return status

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._cancel_pending_timers()
            observer = self._observer
            self._observer = None
            prev_state = self._session.state
            was_active = prev_state in {"monitoring", "paused"}
            watch_scan_id = self._session.watch_scan_id
            app = self._app
            self._app = None
            if prev_state != "idle":
                self._session.state = "stopped"
            self._session.current_file = None
            self._session.active_scanner = None
            self._session.files_remaining = 0

        if observer is not None:
            observer.stop()
            observer.join(timeout=3)

        if was_active and app is not None and watch_scan_id is not None:
            with app.app_context():
                scan = db.session.get(Scan, watch_scan_id)
                if scan is not None and scan.status == "running":
                    scan.status = "completed"
                    scan.completed_at = utc_now()
                    db.session.commit()

        status = self.get_status()
        emit_monitor_event("monitor_status", status)
        return status

    def _cancel_pending_timers(self) -> None:
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()

    def schedule_file_event(self, file_path: Path, event_type: str) -> None:
        """Debounce and enqueue a filesystem event when actively monitoring."""
        with self._lock:
            if self._session.state != "monitoring" or not self._session.directory:
                return
            watch_root = Path(self._session.directory)
            if _is_ignored_path(file_path, watch_root):
                return
            key = str(file_path.resolve()) if file_path.exists() else str(file_path)
            existing = self._timers.pop(key, None)
            if existing is not None:
                existing.cancel()
            timer = threading.Timer(
                self._debounce_seconds,
                self.process_now,
                args=(file_path, event_type),
            )
            timer.daemon = True
            self._timers[key] = timer
            self._session.files_remaining = len(self._timers)

        timer.start()

    def process_now(self, file_path: Path, event_type: str) -> dict[str, Any] | None:
        """Execute incremental scan immediately for a scheduled or test-triggered file event."""
        with self._lock:
            key = str(file_path.resolve()) if file_path.exists() else str(file_path)
            self._timers.pop(key, None)
            if self._session.state != "monitoring" or self._app is None:
                return None
            if not self._session.directory or self._session.watch_scan_id is None:
                return None
            app = self._app
            scan_id = self._session.watch_scan_id
            watch_root = Path(self._session.directory)
            self._session.current_file = file_path.name
            self._session.active_scanner = "HexGuard Incremental Engine"
            self._session.files_remaining = len(self._timers)

        summary = process_incremental_file_event(
            app,
            scan_id=scan_id,
            watch_root=watch_root,
            file_path=file_path,
            event_type=event_type,
        )

        with self._lock:
            self._session.current_file = None
            self._session.active_scanner = None
            self._session.files_remaining = len(self._timers)
            if not summary.get("skipped"):
                self._session.files_scanned += 1
                if "severity_counts" in summary:
                    self._session.severity_counts = dict(summary["severity_counts"])
                self._session.recent_events.appendleft(
                    {
                        "event_type": summary.get("event_type"),
                        "file_path": summary.get("file_path"),
                        "language": summary.get("language"),
                        "scanner": summary.get("scanner"),
                        "findings_count": summary.get("findings_count", 0),
                    }
                )
                for f in summary.get("findings", []):
                    self._session.recent_findings.appendleft(f)

        emit_monitor_event("monitor_status", self.get_status())
        return summary

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "project_id": self._session.project_id,
                "directory": self._session.directory,
                "watch_scan_id": self._session.watch_scan_id,
                "state": self._session.state,
                "current_file": self._session.current_file,
                "active_scanner": self._session.active_scanner,
                "files_scanned": self._session.files_scanned,
                "files_remaining": self._session.files_remaining,
                "severity_counts": dict(self._session.severity_counts),
                "recent_events": list(self._session.recent_events),
                "recent_findings": list(self._session.recent_findings),
            }


live_monitor_manager = LiveMonitorManager()
