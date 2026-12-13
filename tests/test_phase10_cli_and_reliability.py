"""Phase 10 verification: Typer CLI commands, Reliability, Security, and Failure Edge Cases."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from app.extensions import db
from app.models.scan import Scan
from app.scanners.base_scanner import ScannerRunResult
from app.services import project_service, scan_orchestrator, scan_service
from cli.main import app as cli_app

runner = CliRunner()


def test_cli_full_command_suite(app, tmp_path: Path):
    proj_dir = tmp_path / "cli_demo"
    proj_dir.mkdir()
    py_file = proj_dir / "vuln.py"
    py_file.write_text(
        'AWS = "AKIAIOSFODNN7EXAMPLE"\n'
        'cursor.execute("SELECT * FROM users WHERE name=\'" + user + "\'")\n'
        'eval(payload)\n',
        encoding="utf-8",
    )
    (proj_dir / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")

    # 1. Single-file scan (--json)
    res_single = runner.invoke(cli_app, ["scan", str(py_file), "--json"])
    assert res_single.exit_code == 0, res_single.output
    data_single = json.loads(res_single.output)
    assert data_single["total_findings"] >= 2
    assert "AKIAIOSFODNN7EXAMPLE" not in res_single.output  # Secret masked

    # 2. Directory scan with CI/CD --fail-on threshold
    res_ci = runner.invoke(
        cli_app,
        ["scan", str(proj_dir), "--profile", "deep", "--fail-on", "critical", "--json"],
    )
    assert res_ci.exit_code == 1
    data_dir = json.loads(res_ci.output)
    scan_code_1 = data_dir["scan_code"]

    # 3. Fix one issue & run second directory scan -> compare
    py_file.write_text('print("hardened")\n', encoding="utf-8")
    res_dir_2 = runner.invoke(
        cli_app,
        ["scan", str(proj_dir), "--profile", "standard", "--language", "python", "--json"],
    )
    assert res_dir_2.exit_code == 0
    scan_code_2 = json.loads(res_dir_2.output)["scan_code"]

    res_cmp = runner.invoke(cli_app, ["compare", scan_code_1, scan_code_2, "--json"])
    assert res_cmp.exit_code == 0
    cmp_data = json.loads(res_cmp.output)
    assert len(cmp_data["resolved"]) >= 1

    # 4. ZIP scan
    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(proj_dir / "requirements.txt", arcname="requirements.txt")
    res_zip = runner.invoke(cli_app, ["scan", str(zip_path), "--json"])
    assert res_zip.exit_code == 0

    # 5. Dependencies, Languages, Scanners, History, Status
    assert runner.invoke(cli_app, ["dependencies", str(proj_dir), "--json"]).exit_code == 0
    assert runner.invoke(cli_app, ["languages", "--json"]).exit_code == 0
    assert runner.invoke(cli_app, ["scanners", "--json"]).exit_code == 0
    assert runner.invoke(cli_app, ["history", "--json"]).exit_code == 0
    res_status = runner.invoke(cli_app, ["status", "--json"])
    assert res_status.exit_code == 0
    assert json.loads(res_status.output)["scans"] >= 3

    # 6. Report generation via CLI
    pdf_out = tmp_path / "audit.pdf"
    res_rpt = runner.invoke(cli_app, ["report", scan_code_1, "--format", "pdf", "--output", str(pdf_out)])
    assert res_rpt.exit_code == 0, res_rpt.output
    assert pdf_out.is_file()
    assert pdf_out.read_bytes().startswith(b"%PDF-")

    # 7. Watchdog short session
    res_watch = runner.invoke(cli_app, ["watch", str(proj_dir), "--duration", "0.2"])
    assert res_watch.exit_code == 0

    # 8. Non-existent target exits cleanly with code 2
    res_bad = runner.invoke(cli_app, ["scan", str(tmp_path / "missing_dir")])
    assert res_bad.exit_code == 2


def test_reliability_empty_binary_corrupt_zip_timeout_recovery_and_no_exec(app, client, tmp_path: Path, monkeypatch):
    # 1. Empty directory scan completes cleanly with 0 findings
    empty_dir = tmp_path / "empty_proj"
    empty_dir.mkdir()
    p_empty = project_service.get_or_create_project(
        name="Empty Project", source_type="directory", source_location=str(empty_dir)
    )
    s_empty = scan_service.prepare_scan_record(
        project_id=p_empty.id, scan_type="directory", profile="standard", target_summary=str(empty_dir)
    )
    scan_orchestrator.execute_scan(s_empty.id, empty_dir, cleanup_target=False)
    assert s_empty.status == "completed"
    assert s_empty.total_findings == 0

    # 2. Unsupported & binary files are never analyzed as source code; code is never executed
    marker = tmp_path / "SHOULD_NOT_EXIST.txt"
    mixed_dir = tmp_path / "mixed_bin"
    mixed_dir.mkdir()
    (mixed_dir / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x01binary")
    (mixed_dir / "data.xyzunknown").write_text("random custom format", encoding="utf-8")
    (mixed_dir / "trap.py").write_text(
        f'open(r"{marker}", "w").write("executed!")\n'
        'eval("1 + 1")\n',
        encoding="utf-8",
    )
    p_mixed = project_service.get_or_create_project(
        name="Binary Safety Check", source_type="directory", source_location=str(mixed_dir)
    )
    s_mixed = scan_service.prepare_scan_record(
        project_id=p_mixed.id, scan_type="directory", profile="standard", target_summary=str(mixed_dir)
    )
    scan_orchestrator.execute_scan(s_mixed.id, mixed_dir, cleanup_target=False)
    assert s_mixed.status == "completed"
    assert not marker.exists()

    # 3. Corrupted ZIP upload rejected safely with 400
    resp_corrupt = client.post(
        "/api/scans",
        data={
            "source_type": "zip",
            "profile": "standard",
            "zip_file": (io.BytesIO(b"not-a-valid-zip-stream"), "corrupt.zip"),
        },
        content_type="multipart/form-data",
    )
    assert resp_corrupt.status_code == 400
    assert "error" in resp_corrupt.get_json()

    # 4. Scanner timeout/failure is gracefully logged as limitation without crashing scan
    def _failing_run(*_args, **_kwargs):
        return ScannerRunResult(
            scanner_name="semgrep",
            succeeded=False,
            error_message="Timed out after 60s",
        )

    from app.scanners.base_scanner import ScannerStatus
    from app.scanners.semgrep_scanner import SemgrepScanner

    monkeypatch.setattr(
        SemgrepScanner,
        "check_availability",
        lambda self: ScannerStatus(
            name="semgrep",
            display_name="Semgrep",
            engine_type="sast",
            is_builtin=False,
            is_available=True,
            version="1.0.0",
            executable_path="semgrep",
            requires_network=False,
            supported_languages=["Python"],
            status_message="Mock available",
        ),
    )
    monkeypatch.setattr(SemgrepScanner, "scan", _failing_run)

    s_fail = scan_service.prepare_scan_record(
        project_id=p_mixed.id, scan_type="directory", profile="deep", target_summary=str(mixed_dir)
    )
    scan_orchestrator.execute_scan(s_fail.id, mixed_dir, cleanup_target=False)
    assert s_fail.status == "completed"
    assert "Timed out after 60s" in (s_fail.limitations_json or "")

    # 5. Interrupted scan recovery
    stale = scan_service.prepare_scan_record(
        project_id=p_empty.id, scan_type="directory", profile="standard", target_summary=str(empty_dir)
    )
    stale.status = "running"
    db.session.commit()
    recovered = scan_orchestrator.recover_interrupted_scans()
    assert recovered >= 1
    assert db.session.get(Scan, stale.id).status == "interrupted"
