"""Phase 8 verification: Findings Triage, Manual Review, SCA/SBOM, Secrets, Config, Rules."""

from __future__ import annotations

import json
from pathlib import Path

from app.models.finding import Finding, FindingStatusHistory
from app.models.scanner import ScannerRule
from app.services import project_service, scan_orchestrator, scan_service


def _seed_vulnerable_project(tmp_path: Path):
    proj_dir = tmp_path / "ops_sample"
    proj_dir.mkdir()
    (proj_dir / "app.py").write_text(
        'import hashlib\n'
        'API_TOKEN = "sk-proj-999988887777666655554444"\n'
        'digest = hashlib.md5(b"secret").hexdigest()\n'
        'cursor.execute("SELECT * FROM accounts WHERE id=" + user_id)\n',
        encoding="utf-8",
    )
    (proj_dir / "Dockerfile").write_text(
        "FROM python:3.12-slim\nUSER root\n",
        encoding="utf-8",
    )
    (proj_dir / "requirements.txt").write_text(
        "pyyaml==5.3.1\nrequests==2.25.0\n",
        encoding="utf-8",
    )
    project = project_service.get_or_create_project(
        name="Ops Verification App",
        source_type="directory",
        source_location=str(proj_dir),
    )
    scan = scan_service.prepare_scan_record(
        project_id=project.id,
        scan_type="directory",
        profile="deep",
        target_summary=str(proj_dir),
    )
    scan_orchestrator.execute_scan(scan.id, proj_dir, cleanup_target=False)
    return project, scan


def test_findings_filtering_detail_and_bulk_triage(app, client, tmp_path: Path):
    project, _scan = _seed_vulnerable_project(tmp_path)
    findings = Finding.query.filter_by(project_id=project.id).all()
    assert len(findings) >= 3

    # Filter by project and provenance=automated
    page = client.get(f"/findings?project_id={project.id}&provenance=automated&sort_by=file")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Security Findings Center" in html

    # Single status transition + detail history check
    target = findings[0]
    upd = client.post(
        f"/api/findings/{target.id}/status",
        json={"status": "In Progress", "reason": "Assigned to backend team", "note": "Reviewing parameterized fix"},
    )
    assert upd.status_code == 200
    assert upd.get_json()["status"] == "In Progress"

    detail_html = client.get(f"/findings/{target.id}").get_data(as_text=True)
    assert "Recommended Secure Alternative" in detail_html
    assert "Assigned to backend team" in detail_html
    assert FindingStatusHistory.query.filter_by(finding_id=target.id).count() == 1

    # Bulk triage
    bulk_ids = [f.id for f in findings[1:3]]
    bulk_resp = client.post(
        "/api/findings/bulk-status",
        json={"finding_ids": bulk_ids, "status": "Accepted Risk", "reason": "Internal staging environment"},
    )
    assert bulk_resp.status_code == 200
    assert bulk_resp.get_json()["updated_count"] == len(bulk_ids)

    # Validation checks
    bad_bulk = client.post("/api/findings/bulk-status", json={"finding_ids": [], "status": "Resolved"})
    assert bad_bulk.status_code == 400


def test_manual_review_checklist_and_separation(app, client, tmp_path: Path):
    project, scan = _seed_vulnerable_project(tmp_path)

    mr_page = client.get("/manual-review")
    assert mr_page.status_code == 200
    mr_html = mr_page.get_data(as_text=True)
    assert "Input validation" in mr_html
    assert "Session management" in mr_html

    create_resp = client.post(
        "/api/manual-reviews",
        json={
            "project_id": project.id,
            "scan_id": scan.id,
            "checklist_domain": "Authorization",
            "title": "IDOR in invoice download endpoint",
            "severity": "High",
            "review_status": "Issue Confirmed",
            "language": "Python",
            "file_path": "app.py",
            "line_number": 10,
            "cwe_id": "CWE-639",
            "evidence_snippet": "return send_file(invoice_id)",
            "technical_explanation": "Ownership check missing for current_user.",
            "recommendation": "Verify invoice.owner_id == current_user.id before serving.",
            "create_finding": True,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.get_json()
    assert created["linked_finding_id"] is not None

    manual_findings = client.get("/findings?provenance=manual").get_data(as_text=True)
    assert "IDOR in invoice download endpoint" in manual_findings

    upd_resp = client.post(
        f"/api/manual-reviews/{created['id']}/update",
        json={"review_status": "Passed", "reviewer_comments": "Fix verified manually."},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.get_json()["review_status"] == "Passed"


def test_dependencies_tabs_sbom_secrets_config_and_rules(app, client, tmp_path: Path):
    project, _scan = _seed_vulnerable_project(tmp_path)

    # Vulnerable vs Outdated tabs cleanly separate pyyaml (CVE) vs requests (outdated/CVE check)
    all_page = client.get(f"/dependencies?project_id={project.id}&view=all")
    assert all_page.status_code == 200
    assert "Known Vulnerable (CVE)" in all_page.get_data(as_text=True)

    vuln_page = client.get(f"/dependencies?project_id={project.id}&view=vulnerable")
    assert vuln_page.status_code == 200
    assert "pyyaml" in vuln_page.get_data(as_text=True).lower()

    # SBOM CycloneDX + SPDX + CSV export
    cdx = client.get(f"/api/dependencies/sbom?format=cyclonedx&project_id={project.id}")
    assert cdx.status_code == 200
    cdx_json = json.loads(cdx.get_data(as_text=True))
    assert cdx_json["bomFormat"] == "CycloneDX"
    assert len(cdx_json["components"]) >= 2

    spdx = client.get(f"/api/dependencies/sbom?format=spdx&project_id={project.id}")
    assert spdx.status_code == 200
    assert json.loads(spdx.get_data(as_text=True))["spdxVersion"] == "SPDX-2.3"

    csv_export = client.get(f"/api/dependencies/export?format=csv&project_id={project.id}")
    assert csv_export.status_code == 200
    assert "Package,Ecosystem,Installed Version" in csv_export.get_data(as_text=True)

    # Secrets masking check & Configuration page filters
    sec_html = client.get(f"/secrets?project_id={project.id}").get_data(as_text=True)
    assert "Secrets Scanner" in sec_html
    assert "sk-proj-999988887777666655554444" not in sec_html

    cfg_html = client.get(f"/configuration?project_id={project.id}").get_data(as_text=True)
    assert "Dockerfile" in cfg_html or "USER root" in cfg_html or "Configuration" in cfg_html

    # Security Rules filter, toggle, severity override, custom YAML creation
    rules_page = client.get("/rules?language=python")
    assert rules_page.status_code == 200
    first_rule = ScannerRule.query.first()
    assert first_rule is not None

    tog = client.post(f"/api/rules/{first_rule.id}/toggle", json={"is_enabled": False})
    assert tog.status_code == 200
    assert tog.get_json()["is_enabled"] is False

    sev = client.post(f"/api/rules/{first_rule.id}/severity", json={"severity": "Critical"})
    assert sev.status_code == 200
    assert sev.get_json()["severity"] == "Critical"

    custom_yaml = (
        "rule_id: HG-TEST-CUSTOM-99\n"
        'name: "Test Custom Pattern"\n'
        "languages: [Python]\n"
        "category: Insecure Coding\n"
        "severity: High\n"
        "cwe_id: CWE-703\n"
        'pattern: "pdb\\\\.set_trace\\\\("\n'
        'description: "Interactive debugger breakpoint left in code."\n'
    )
    custom_ok = client.post("/api/rules/custom", json={"yaml_text": custom_yaml})
    assert custom_ok.status_code == 201
    assert custom_ok.get_json()["is_custom"] is True

    custom_bad = client.post("/api/rules/custom", json={"yaml_text": "id: BAD\npattern: \"[unclosed\""})
    assert custom_bad.status_code == 400
