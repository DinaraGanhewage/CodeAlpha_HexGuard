"""Phase 7 verification: Watchdog Live Monitor, incremental analysis, and Code Explorer."""

from __future__ import annotations

from pathlib import Path

from app.extensions import db
from app.models.finding import Finding
from app.models.scan import Scan
from app.monitoring.file_monitor import _is_ignored_path, live_monitor_manager
from app.services import project_service, scan_orchestrator, scan_service


def test_live_monitor_lifecycle_and_incremental_events(app, client, tmp_path: Path):
    project_dir = tmp_path / "monitored_app"
    project_dir.mkdir()
    target_file = project_dir / "routes.py"
    target_file.write_text("print('boot')\n", encoding="utf-8")

    # Validation check: missing target fails with 400
    bad_resp = client.post("/api/monitor/start", json={})
    assert bad_resp.status_code == 400

    # Ignored directory helper check
    assert _is_ignored_path(project_dir / ".venv" / "lib.py", project_dir) is True
    assert _is_ignored_path(project_dir / "node_modules" / "pkg" / "index.js", project_dir) is True
    assert _is_ignored_path(target_file, project_dir) is False

    try:
        start_resp = client.post("/api/monitor/start", json={"directory": str(project_dir)})
        assert start_resp.status_code == 200
        started = start_resp.get_json()
        assert started["state"] == "monitoring"
        watch_scan_id = started["watch_scan_id"]
        assert watch_scan_id is not None

        # Simulate newly saved vulnerable code
        target_file.write_text(
            "import subprocess\ndef run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)\n",
            encoding="utf-8",
        )
        summary_create = live_monitor_manager.process_now(target_file, "created")
        assert summary_create is not None
        assert summary_create["findings_count"] >= 1
        assert summary_create["language"] == "Python"

        status_resp = client.get("/api/monitor/status").get_json()
        assert status_resp["files_scanned"] >= 1
        assert sum(status_resp["severity_counts"].values()) >= 1

        # Pause blocks incremental processing until resumed
        paused = client.post("/api/monitor/pause").get_json()
        assert paused["state"] == "paused"
        assert live_monitor_manager.process_now(target_file, "modified") is None

        resumed = client.post("/api/monitor/resume").get_json()
        assert resumed["state"] == "monitoring"

        # Fix the vulnerability and re-run incremental scan
        target_file.write_text(
            "import subprocess\ndef run_cmd(arg):\n    return subprocess.run(['echo', arg], shell=False)\n",
            encoding="utf-8",
        )
        summary_mod = live_monitor_manager.process_now(target_file, "modified")
        assert summary_mod is not None
        assert summary_mod["findings_count"] == 0

        # Re-introduce vulnerability then delete the file -> marked Resolved
        target_file.write_text("eval(user_input)\n", encoding="utf-8")
        live_monitor_manager.process_now(target_file, "modified")
        target_file.unlink()
        summary_del = live_monitor_manager.process_now(target_file, "deleted")
        assert summary_del is not None
        assert summary_del["event_type"] == "deleted"
        assert summary_del["resolved_count"] >= 1

        resolved = Finding.query.filter_by(scan_id=watch_scan_id, file_path="routes.py").all()
        assert resolved
        assert all(f.status == "Resolved" for f in resolved)

        stopped = client.post("/api/monitor/stop").get_json()
        assert stopped["state"] == "stopped"
        watch_scan = db.session.get(Scan, watch_scan_id)
        assert watch_scan is not None
        assert watch_scan.status == "completed"
    finally:
        live_monitor_manager.stop()


def test_code_explorer_tree_file_search_and_version_diff(app, client, tmp_path: Path):
    proj_dir = tmp_path / "explorer_proj"
    proj_dir.mkdir()
    py_file = proj_dir / "auth.py"
    py_file.write_text(
        'API_KEY = "sk-proj-1234567890abcdefghijklmnop"\n'
        'query = "SELECT * FROM users WHERE name=\'" + username + "\'"\n',
        encoding="utf-8",
    )

    project = project_service.get_or_create_project(
        name="Explorer Test App",
        source_type="directory",
        source_location=str(proj_dir),
    )

    scan1 = scan_service.prepare_scan_record(
        project_id=project.id,
        scan_type="directory",
        profile="standard",
        target_summary=str(proj_dir),
    )
    scan_orchestrator.execute_scan(scan1.id, proj_dir, cleanup_target=False)

    # Modify file for scan 2 so diff_lines are generated
    py_file.write_text(
        'API_KEY = "sk-proj-1234567890abcdefghijklmnop"\n'
        'cursor.execute("SELECT * FROM users WHERE name = ?", (username,))\n',
        encoding="utf-8",
    )
    scan2 = scan_service.prepare_scan_record(
        project_id=project.id,
        scan_type="directory",
        profile="standard",
        target_summary=str(proj_dir),
    )
    scan_orchestrator.execute_scan(scan2.id, proj_dir, cleanup_target=False)

    page = client.get(f"/code-explorer?project_id={project.id}&scan_id={scan2.id}")
    assert page.status_code == 200
    assert "Explorer Test App" in page.get_data(as_text=True)

    tree = client.get(f"/api/code-explorer/tree?project_id={project.id}&scan_id={scan2.id}").get_json()
    assert tree["scan_id"] == scan2.id
    assert len(tree["files"]) == 1
    assert tree["files"][0]["path"] == "auth.py"
    assert tree["files"][0]["findings_count"] >= 1

    file_resp = client.get(
        f"/api/code-explorer/file?project_id={project.id}&scan_id={scan2.id}&path=auth.py"
    ).get_json()
    assert file_resp["language"] == "Python"
    assert "sk-proj-1234567890abcdefghijklmnop" not in file_resp["content"]
    assert file_resp["previous_scan_code"] == scan1.scan_code
    assert any(line.startswith("-") for line in file_resp["diff_lines"])
    assert any(line.startswith("+") for line in file_resp["diff_lines"])

    search_resp = client.get(
        f"/api/code-explorer/search?project_id={project.id}&scan_id={scan2.id}&q=cursor.execute"
    ).get_json()
    assert len(search_resp["matches"]) == 1
    assert search_resp["matches"][0]["path"] == "auth.py"
