"""Phase 5 verification: Orchestration, profiles, finding lifecycle, manual review, custom rules, and recovery."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from app.extensions import db
from app.models import AuditLog, Dependency, Finding, Notification, Project, ProjectFile, Scan
from app.services import (
    finding_service,
    manual_review_service,
    notification_service,
    project_service,
    rule_service,
    scan_orchestrator,
    scan_service,
    settings_service,
)


def test_sync_scan_lifecycle_changed_profile_and_reappearance_alert(app, tmp_path: Path):
    proj_dir = tmp_path / "demo_proj"
    proj_dir.mkdir()
    app_py = proj_dir / "app.py"
    app_py.write_text('import os\nos.system("echo " + user_in)\n', encoding="utf-8")
    (proj_dir / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")

    # 1. Standard scan
    scan1 = scan_service.launch_scan(
        project_name="Demo Service",
        source_type="directory",
        target_path=proj_dir,
        profile="standard",
        background=False,
    )
    assert scan1.status == "completed"
    assert scan1.total_findings >= 2
    assert ProjectFile.query.filter_by(scan_id=scan1.id).count() == 2
    assert Dependency.query.filter_by(scan_id=scan1.id, is_vulnerable=True).count() == 1

    # Verify Finding status transition & Project risk recalculation
    cmdi = Finding.query.filter_by(scan_id=scan1.id, rule_id="HG-PY-CMDI-001").first()
    assert cmdi is not None
    updated = finding_service.update_finding_status(
        cmdi.id, "Resolved", reason="Patched temporarily", note="Switched to subprocess"
    )
    assert updated is not None
    assert updated.status == "Resolved"
    assert len(updated.status_history) == 1

    # 2. Changed-only scan without edits should scan 0 files
    scan2 = scan_service.launch_scan(
        project_id=scan1.project_id,
        source_type="directory",
        target_path=proj_dir,
        profile="changed",
        background=False,
    )
    assert scan2.status == "completed"
    assert scan2.files_discovered == 2
    assert scan2.files_scanned == 0

    # 3. Re-running standard scan detects previously Resolved finding reappearing -> notification emitted
    scan3 = scan_service.launch_scan(
        project_id=scan1.project_id,
        source_type="directory",
        target_path=proj_dir,
        profile="standard",
        background=False,
    )
    assert scan3.status == "completed"
    assert Notification.query.filter_by(event_type="finding_reappeared").count() >= 1

    metrics = finding_service.get_dashboard_metrics()
    assert metrics["kpis"]["total_projects"] == 1
    assert metrics["kpis"]["total_scans"] == 3
    assert metrics["kpis"]["total_vulnerabilities"] >= 2


def test_zip_scan_cleans_staging_and_handles_empty_project(app, tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("src/vuln.js", 'eval("alert(1)");\n')
    scan = scan_service.launch_scan(
        project_name="Zip Audit",
        source_type="zip",
        zip_bytes=buf.getvalue(),
        profile="quick",
        background=False,
    )
    assert scan.status == "completed"
    assert scan.total_findings >= 1
    # Staging directory should be cleaned up automatically
    assert list((tmp_path / "tmp").glob("zip_*")) == []

    # Empty project directory completes cleanly with zero findings
    empty_dir = tmp_path / "empty_proj"
    empty_dir.mkdir()
    empty_scan = scan_service.launch_scan(
        project_name="Empty Project",
        source_type="directory",
        target_path=empty_dir,
        profile="standard",
        background=False,
    )
    assert empty_scan.status == "completed"
    assert empty_scan.total_findings == 0


def test_manual_review_custom_rules_preferences_and_interrupted_recovery(app, tmp_path: Path):
    proj = project_service.create_project(name="Manual Audit App")
    scan = scan_service.prepare_scan_record(
        project_id=proj.id, scan_type="project", profile="standard", target_summary="manual"
    )
    scan.status = "running"
    db.session.commit()

    # Recover interrupted scan
    recovered = scan_orchestrator.recover_interrupted_scans()
    assert recovered == 1
    db.session.refresh(scan)
    assert scan.status == "interrupted"

    # Manual review checklist and finding creation
    assert len(manual_review_service.MANUAL_REVIEW_CHECKLIST) == 13
    review = manual_review_service.create_manual_review(
        project_id=proj.id,
        scan_id=scan.id,
        checklist_domain="Authorization",
        title="Missing Ownership Check on Invoice Endpoint",
        severity="High",
        file_path="routes/invoices.py",
        line_number=42,
        technical_explanation="Invoice ID is fetched without verifying current_user ownership.",
        recommendation="Enforce invoice.user_id == current_user.id before returning data.",
        cwe_id="CWE-284",
        review_status="Issue Confirmed",
    )
    assert review.linked_finding_id is not None
    manual_finding = db.session.get(Finding, review.linked_finding_id)
    assert manual_finding is not None
    assert manual_finding.provenance == "manual"

    # Custom rule creation + toggle suppression
    rule = rule_service.create_custom_rule(
        """
rule_id: CUSTOM-PY-TODO-SEC
name: Security FIXME Marker
languages: [Python]
category: Insecure Coding
severity: Medium
confidence: Low
cwe_id: CWE-20
pattern: "TODO_SECURITY"
description: Flag security-tagged TODO markers.
"""
    )
    assert rule.is_custom is True

    test_dir = tmp_path / "rule_test"
    test_dir.mkdir()
    (test_dir / "code.py").write_text('x = "TODO_SECURITY"\n', encoding="utf-8")
    rscan = scan_service.launch_scan(
        project_id=proj.id,
        source_type="directory",
        target_path=test_dir,
        profile="quick",
        background=False,
    )
    assert any(f.rule_id == "CUSTOM-PY-TODO-SEC" for f in rscan.findings)

    # Disabling rule suppresses it on subsequent scan
    rule_service.toggle_rule(rule.id, False)
    rscan2 = scan_service.launch_scan(
        project_id=proj.id,
        source_type="directory",
        target_path=test_dir,
        profile="quick",
        background=False,
    )
    assert not any(f.rule_id == "CUSTOM-PY-TODO-SEC" for f in rscan2.findings)

    # Preferences & notifications
    pref = settings_service.update_user_preferences(theme="light", items_per_page=50)
    assert pref.theme == "light"
    assert pref.items_per_page == 50
    assert notification_service.get_unread_count() >= 1
    assert notification_service.mark_all_notifications_read() >= 1
    assert notification_service.get_unread_count() == 0
    assert AuditLog.query.count() >= 3
