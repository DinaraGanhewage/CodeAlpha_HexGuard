"""Phase 9 verification: Immutable History, Comparison Engine, Reports, and Download Security."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from app.extensions import db
from app.models.report import Report
from app.services import project_service, scan_orchestrator, scan_service


def test_immutable_history_and_configuration_rerun(app, client, tmp_path: Path):
    proj_dir = tmp_path / "hist_proj"
    proj_dir.mkdir()
    target_py = proj_dir / "service.py"
    target_py.write_text(
        'import subprocess\nsubprocess.run("ls -la", shell=True)\n',
        encoding="utf-8",
    )

    project = project_service.get_or_create_project(
        name="Immutable History App",
        source_type="directory",
        source_location=str(proj_dir),
    )
    scan1 = scan_service.prepare_scan_record(
        project_id=project.id,
        scan_type="directory",
        profile="deep",
        target_summary=str(proj_dir),
    )
    scan_orchestrator.execute_scan(scan1.id, proj_dir, cleanup_target=False)

    # Re-run before deletion works and uses original profile
    rerun_resp = client.post(f"/api/history/{scan1.scan_code}/rerun", json={"background": False})
    assert rerun_resp.status_code == 200
    assert rerun_resp.get_json()["status"] == "completed"

    # Delete source directory from disk completely -> historical snapshot still works
    shutil.rmtree(proj_dir)
    hist_page = client.get("/history")
    assert hist_page.status_code == 200
    assert scan1.scan_code in hist_page.get_data(as_text=True)

    detail = client.get(f"/history/{scan1.scan_code}")
    assert detail.status_code == 200
    detail_html = detail.get_data(as_text=True)
    assert "Immutable History App" in detail_html
    assert "service.py" in detail_html

    # Attempting to re-run now that directory is gone returns clean 400 error
    missing_rerun = client.post(f"/api/history/{scan1.scan_code}/rerun", json={"background": False})
    assert missing_rerun.status_code == 400


def test_scan_comparison_fingerprint_and_shifted_line_matching(app, client, tmp_path: Path):
    proj_dir = tmp_path / "cmp_proj"
    proj_dir.mkdir()
    src = proj_dir / "worker.py"
    # Scan 1: eval + md5 (2 findings)
    src.write_text(
        "import hashlib\n"
        "def f1(x): return eval(x)\n"
        "def f2(p): return hashlib.md5(p).hexdigest()\n",
        encoding="utf-8",
    )
    project = project_service.get_or_create_project(
        name="Comparison App",
        source_type="directory",
        source_location=str(proj_dir),
    )
    other_dir = tmp_path / "other_proj"
    other_dir.mkdir()
    (other_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    other_project = project_service.get_or_create_project(
        name="Other Project",
        source_type="directory",
        source_location=str(other_dir),
    )

    s1 = scan_service.prepare_scan_record(
        project_id=project.id, scan_type="directory", profile="standard", target_summary=str(proj_dir)
    )
    scan_orchestrator.execute_scan(s1.id, proj_dir, cleanup_target=False)

    # Scan 2: remove md5 (resolved), keep eval shifted down 4 lines (approximate match), add shell=True (new)
    src.write_text(
        "# comment line 1\n"
        "# comment line 2\n"
        "# comment line 3\n"
        "import subprocess\n"
        "def f1(x): return eval(x)\n"
        "def f3(cmd): return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    s2 = scan_service.prepare_scan_record(
        project_id=project.id, scan_type="directory", profile="standard", target_summary=str(proj_dir)
    )
    scan_orchestrator.execute_scan(s2.id, proj_dir, cleanup_target=False)

    s_other = scan_service.prepare_scan_record(
        project_id=other_project.id, scan_type="directory", profile="standard", target_summary=str(proj_dir)
    )
    scan_orchestrator.execute_scan(s_other.id, proj_dir, cleanup_target=False)

    # Cross-project comparison rejected
    cross = client.get(f"/api/compare?baseline_id={s1.id}&target_id={s_other.id}")
    assert cross.status_code == 400

    # Valid same-project comparison
    cmp_resp = client.get(f"/api/compare?baseline_id={s1.id}&target_id={s2.id}")
    assert cmp_resp.status_code == 200
    data = cmp_resp.get_json()
    assert data["previous_count"] >= 2
    assert data["current_count"] >= 2
    assert len(data["resolved"]) >= 1
    assert len(data["newly_introduced"]) >= 1
    assert len(data["persistent"]) >= 1
    assert data["approximate_match_count"] >= 1

    page = client.get(f"/compare?baseline_id={s1.id}&target_id={s2.id}")
    assert page.status_code == 200
    assert "Approximate" in page.get_data(as_text=True)


def test_multiformat_report_generation_secret_masking_and_download_safety(app, client, tmp_path: Path):
    proj_dir = tmp_path / "rpt_proj"
    proj_dir.mkdir()
    raw_secret = "sk_" + "live_AAAABBBBCCCCDDDDEEEE1111"
    (proj_dir / "main.py").write_text(
        f'SECRET = "{raw_secret}"\n'
        'cursor.execute("SELECT * FROM users WHERE u=" + username)\n',
        encoding="utf-8",
    )
    project = project_service.get_or_create_project(
        name="Report Target",
        source_type="directory",
        source_location=str(proj_dir),
    )
    scan = scan_service.prepare_scan_record(
        project_id=project.id, scan_type="directory", profile="deep", target_summary=str(proj_dir)
    )
    scan_orchestrator.execute_scan(scan.id, proj_dir, cleanup_target=False)

    for fmt in ("pdf", "html", "json", "csv", "sarif", "sbom"):
        resp = client.post(
            "/api/reports/generate",
            json={"scope": "scan", "report_format": fmt, "scan_id": scan.id},
        )
        assert resp.status_code == 201, f"Failed creating {fmt}: {resp.get_data(as_text=True)}"
        payload = resp.get_json()
        assert payload["file_size_bytes"] > 0

        dl = client.get(payload["download_url"])
        assert dl.status_code == 200
        raw_bytes = dl.get_data()
        assert raw_secret.encode("utf-8") not in raw_bytes

        if fmt == "pdf":
            assert raw_bytes.startswith(b"%PDF-")
        elif fmt == "sarif":
            sarif = json.loads(raw_bytes.decode("utf-8"))
            assert sarif["version"] == "2.1.0"
            assert sarif["runs"][0]["tool"]["driver"]["name"] == "HexGuard"
        elif fmt == "json":
            doc = json.loads(raw_bytes.decode("utf-8"))
            assert doc["severity_counts"]["total"] >= 2
        elif fmt == "html":
            assert "HexGuard Security Audit Report" in raw_bytes.decode("utf-8")

    # Path traversal protection test: report pointing outside REPORTS_DIR fails download
    tampered = Report.query.first()
    assert tampered is not None
    tampered.file_path = str(Path("C:/Windows/win.ini"))
    db.session.commit()
    bad_dl = client.get(f"/reports/{tampered.id}/download")
    assert bad_dl.status_code == 404
