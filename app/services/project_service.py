"""Project management service shared by Web Dashboard and CLI."""

from __future__ import annotations

import json
import re

from app.analysis.risk_calculator import compute_risk_score
from app.extensions import db
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.project import Project, ProjectSetting
from app.models.scan import Scan
from app.services.audit_service import record_audit_log


def _slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    return cleaned or "project"


def _unique_slug(name: str) -> str:
    base = _slugify(name)[:140]
    candidate = base
    counter = 2
    while Project.query.filter_by(slug=candidate).first() is not None:
        candidate = f"{base}-{counter}"
        counter += 1
    return candidate


def create_project(
    *,
    name: str,
    source_type: str = "directory",
    source_location: str | None = None,
    description: str | None = None,
    actor: str = "reviewer",
) -> Project:
    """Create a new audited project with default ProjectSetting."""
    cleaned_name = (name or "").strip()
    if not cleaned_name:
        raise ValueError("Project name is required.")

    project = Project(
        name=cleaned_name[:160],
        slug=_unique_slug(cleaned_name),
        description=(description or "").strip() or None,
        source_type=source_type,
        source_location=source_location,
    )
    db.session.add(project)
    db.session.flush()

    db.session.add(
        ProjectSetting(
            project_id=project.id,
            default_profile="standard",
            auto_detect_languages=True,
            watch_path=source_location if source_type == "directory" else None,
        )
    )
    db.session.commit()

    record_audit_log(
        action="project_created",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        actor=actor,
        summary=f"Created project '{project.name}' ({source_type})",
    )
    return project


def get_or_create_project(
    *,
    name: str,
    source_type: str = "directory",
    source_location: str | None = None,
) -> Project:
    """Fetch existing project by exact name or location, or create a new one."""
    cleaned_name = (name or "").strip()
    if source_location:
        existing_loc = Project.query.filter_by(source_location=source_location).first()
        if existing_loc is not None:
            return existing_loc
    existing_name = Project.query.filter_by(name=cleaned_name).first()
    if existing_name is not None:
        return existing_name
    return create_project(
        name=cleaned_name,
        source_type=source_type,
        source_location=source_location,
    )


def list_projects() -> list[Project]:
    """Return all projects ordered by latest scan or creation time."""
    return Project.query.order_by(
        Project.last_scan_at.desc(), Project.created_at.desc()
    ).all()


def get_project(project_id: int) -> Project | None:
    """Fetch project by ID."""
    return db.session.get(Project, project_id)


def rename_project(project_id: int, new_name: str, *, actor: str = "reviewer") -> Project | None:
    """Rename an existing project."""
    cleaned = (new_name or "").strip()
    if not cleaned:
        raise ValueError("New project name cannot be empty.")
    project = db.session.get(Project, project_id)
    if project is None:
        return None
    old_name = project.name
    project.name = cleaned[:160]
    db.session.commit()
    record_audit_log(
        action="project_renamed",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        actor=actor,
        summary=f"Renamed project '{old_name}' -> '{project.name}'",
    )
    return project


def delete_project(project_id: int, *, actor: str = "reviewer") -> bool:
    """Delete a project and cascade its scan records."""
    project = db.session.get(Project, project_id)
    if project is None:
        return False
    name = project.name
    db.session.delete(project)
    db.session.commit()
    record_audit_log(
        action="project_deleted",
        entity_type="project",
        entity_id=project_id,
        actor=actor,
        summary=f"Deleted project '{name}'",
    )
    return True


def update_project_settings(
    project_id: int,
    *,
    default_profile: str | None = None,
    auto_detect_languages: bool | None = None,
    excluded_dirs: list[str] | None = None,
    excluded_extensions: list[str] | None = None,
    watch_path: str | None = None,
) -> ProjectSetting | None:
    """Update per-project scanning and exclusion settings."""
    project = db.session.get(Project, project_id)
    if project is None:
        return None
    setting = project.setting
    if setting is None:
        setting = ProjectSetting(project_id=project.id)
        db.session.add(setting)

    if default_profile is not None:
        setting.default_profile = default_profile
    if auto_detect_languages is not None:
        setting.auto_detect_languages = bool(auto_detect_languages)
    if excluded_dirs is not None:
        setting.excluded_dirs_json = json.dumps([d.strip() for d in excluded_dirs if d.strip()])
    if excluded_extensions is not None:
        setting.excluded_extensions_json = json.dumps(
            [e.strip() for e in excluded_extensions if e.strip()]
        )
    if watch_path is not None:
        setting.watch_path = watch_path.strip() or None

    db.session.commit()
    record_audit_log(
        action="project_settings_updated",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        summary=f"Updated scan settings for '{project.name}'",
    )
    return setting


def recalculate_project_risk(project_id: int) -> float:
    """Recompute a project's risk score from findings of its latest completed scan."""
    project = db.session.get(Project, project_id)
    if project is None:
        return 0.0
    latest_scan = (
        Scan.query.filter_by(project_id=project_id, status="completed")
        .order_by(Scan.completed_at.desc(), Scan.id.desc())
        .first()
    )
    if latest_scan is None:
        project.risk_score = 0.0
        db.session.commit()
        return 0.0

    score, _tier = compute_risk_score(latest_scan.findings)
    project.risk_score = score
    db.session.commit()
    return score


def get_project_summary(project_id: int) -> dict | None:
    """Return full aggregated overview for one project."""
    project = db.session.get(Project, project_id)
    if project is None:
        return None

    scans = Scan.query.filter_by(project_id=project_id).order_by(Scan.created_at.desc()).all()
    latest_completed = next((s for s in scans if s.status == "completed"), None)

    findings = (
        Finding.query.filter_by(scan_id=latest_completed.id).all()
        if latest_completed
        else []
    )
    deps = (
        Dependency.query.filter_by(scan_id=latest_completed.id).all()
        if latest_completed
        else []
    )

    languages = {}
    if project.detected_languages_json:
        try:
            languages = json.loads(project.detected_languages_json)
        except json.JSONDecodeError:
            languages = {}

    return {
        "project": project,
        "scans": scans,
        "latest_scan": latest_completed,
        "findings": findings,
        "dependencies": deps,
        "languages": languages,
        "vulnerable_deps": sum(1 for d in deps if d.is_vulnerable),
        "outdated_deps": sum(1 for d in deps if d.is_outdated and not d.is_vulnerable),
    }
