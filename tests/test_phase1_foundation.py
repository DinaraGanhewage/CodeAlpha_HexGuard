"""Phase 1 verification: App factory, 17 SQLAlchemy models, migrations, and seeding."""

from __future__ import annotations

from sqlalchemy import inspect

from app.bootstrap import seed_defaults
from app.extensions import db
from app.models import (
    AuditLog,
    Dependency,
    Finding,
    FindingStatusHistory,
    ManualReview,
    Notification,
    Project,
    ProjectFile,
    ProjectSetting,
    Report,
    Scan,
    ScanConfiguration,
    ScanJob,
    ScannerEngine,
    ScannerRule,
    User,
    UserPreference,
)


def test_health_endpoint_and_app_boot(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["status"] == "ok"
    assert payload["application"] == "HexGuard"
    assert payload["database"] == "connected"
    assert payload["registered_engines"] == 10
    assert "hexguard-builtin" in payload["available_engines"]


def test_all_17_models_created_and_seeded(app):
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    expected_tables = {
        "users",
        "user_preferences",
        "projects",
        "project_files",
        "project_settings",
        "scan_configurations",
        "scans",
        "scan_jobs",
        "findings",
        "finding_status_history",
        "scanner_engines",
        "scanner_rules",
        "dependencies",
        "manual_reviews",
        "notifications",
        "reports",
        "audit_logs",
    }
    assert expected_tables.issubset(tables)

    # Verify idempotent seeding
    seed_defaults()
    assert User.query.filter_by(username="reviewer").count() == 1
    assert UserPreference.query.count() == 1
    assert ScannerEngine.query.count() == 10


def test_full_relational_persistence_and_cascade(app):
    reviewer = User.query.filter_by(username="reviewer").first()
    assert reviewer is not None

    project = Project(
        name="Sample App",
        slug="sample-app",
        source_type="directory",
        source_location="/tmp/sample",
    )
    db.session.add(project)
    db.session.flush()

    db.session.add(ProjectSetting(project_id=project.id, default_profile="deep"))
    cfg = ScanConfiguration(name="Standard", profile="standard")
    db.session.add(cfg)
    db.session.flush()

    scan = Scan(
        scan_code="SCAN-001",
        project_id=project.id,
        configuration_id=cfg.id,
        scan_type="project",
        profile="standard",
        status="completed",
        files_scanned=1,
        total_findings=1,
        high_count=1,
    )
    db.session.add(scan)
    db.session.flush()

    db.session.add(ScanJob(scan_id=scan.id, state="completed", progress_percent=100))
    db.session.add(
        ProjectFile(
            project_id=project.id,
            scan_id=scan.id,
            relative_path="app.py",
            filename="app.py",
            extension=".py",
            file_category="source",
            language="Python",
            coverage_status="Partial",
            content_snapshot="print('hello')\n",
        )
    )
    finding = Finding(
        fingerprint="fp-sqli-app-py-10",
        project_id=project.id,
        scan_id=scan.id,
        title="SQL Injection Risk",
        category="Injection",
        severity="High",
        confidence="High",
        language="Python",
        file_path="app.py",
        line_start=10,
        line_end=10,
        cwe_id="CWE-89",
        owasp_category="A03:2021 - Injection",
        scanner_name="hexguard-builtin",
        rule_id="HG-PY-SQLI-001",
    )
    db.session.add(finding)
    db.session.flush()

    db.session.add(
        FindingStatusHistory(
            finding_id=finding.id,
            from_status="New",
            to_status="Open",
            changed_by=reviewer.username,
            note="Triaged during review",
        )
    )
    db.session.add(
        Dependency(
            project_id=project.id,
            scan_id=scan.id,
            manifest_path="requirements.txt",
            ecosystem="pypi",
            package_name="flask",
            installed_version="2.0.0",
            is_outdated=True,
            is_vulnerable=False,
        )
    )
    db.session.add(
        ManualReview(
            project_id=project.id,
            scan_id=scan.id,
            reviewer_id=reviewer.id,
            linked_finding_id=finding.id,
            checklist_domain="Database query safety",
            title="Check raw SQL cursor",
            severity="High",
        )
    )
    db.session.add(
        ScannerRule(
            rule_id="HG-PY-SQLI-001",
            name="SQL Injection",
            engine_name="hexguard-builtin",
            language="Python",
            category="Injection",
            severity="High",
        )
    )
    db.session.add(
        Notification(
            event_type="finding_high",
            severity="High",
            title="High severity finding detected",
            message="SQL Injection detected in app.py",
            project_id=project.id,
            scan_id=scan.id,
            finding_id=finding.id,
        )
    )
    db.session.add(
        Report(
            report_code="RPT-001",
            project_id=project.id,
            scan_id=scan.id,
            title="Audit Report",
            report_format="pdf",
            file_path="reports/audit.pdf",
        )
    )
    db.session.add(
        AuditLog(
            actor="reviewer",
            action="scan_completed",
            entity_type="scan",
            entity_id="SCAN-001",
            project_id=project.id,
            summary="Completed SCAN-001",
        )
    )
    db.session.commit()

    assert Project.query.count() == 1
    assert Scan.query.first().findings[0].status_history[0].to_status == "Open"

    # Deleting project should cascade project-owned records cleanly
    db.session.delete(project)
    db.session.commit()
    assert Scan.query.count() == 0
    assert Finding.query.count() == 0
    assert ProjectFile.query.count() == 0
    assert Dependency.query.count() == 0
    assert ManualReview.query.count() == 0
