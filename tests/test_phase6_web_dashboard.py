"""Phase 6 verification: Web Dashboard routes, themes, Projects, New Scan API, Search, and Diagnostics."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path


def test_all_19_sidebar_routes_render_cleanly(client):
    routes = [
        "/",
        "/dashboard",
        "/scans/new",
        "/projects",
        "/live-monitor",
        "/code-explorer",
        "/findings",
        "/dependencies",
        "/secrets",
        "/configuration",
        "/manual-review",
        "/history",
        "/compare",
        "/reports",
        "/rules",
        "/intelligence",
        "/integrations",
        "/notifications",
        "/audit-logs",
        "/settings",
        "/help",
    ]
    for path in routes:
        resp = client.get(path)
        assert resp.status_code == 200, f"Route {path} returned {resp.status_code}"

    # Default landing route renders New Scan with Drag & Drop + File/Folder/Path selection
    home_html = client.get("/").get_data(as_text=True)
    assert "Security Scan Center" in home_html
    assert "Drag &amp; Drop" in home_html

    # Verify empty state on Dashboard with fresh DB
    dash_html = client.get("/dashboard").get_data(as_text=True)
    assert "No Security Scans Recorded Yet" in dash_html


def test_theme_persistence_and_settings_api(client):
    resp = client.post("/api/settings/preferences", json={"theme": "light", "items_per_page": 50})
    assert resp.status_code == 200
    assert resp.get_json()["theme"] == "light"
    assert resp.get_json()["items_per_page"] == 50

    html = client.get("/").get_data(as_text=True)
    assert 'data-theme-pref="light"' in html

    bad = client.post("/api/settings/preferences", json={"theme": "neon"})
    assert bad.status_code == 400


def test_project_crud_and_filesystem_browser(client, tmp_path: Path):
    create_resp = client.post(
        "/api/projects",
        json={"name": "Portal API", "source_type": "directory", "source_location": str(tmp_path)},
    )
    assert create_resp.status_code == 201
    proj_id = create_resp.get_json()["id"]

    detail_resp = client.get(f"/projects/{proj_id}")
    assert detail_resp.status_code == 200
    assert "Portal API" in detail_resp.get_data(as_text=True)

    rename_resp = client.post(f"/api/projects/{proj_id}/rename", json={"name": "Portal API v2"})
    assert rename_resp.status_code == 200
    assert rename_resp.get_json()["name"] == "Portal API v2"

    set_resp = client.post(
        f"/api/projects/{proj_id}/settings",
        json={"default_profile": "deep", "excluded_dirs": "vendor,dist"},
    )
    assert set_resp.status_code == 200
    assert set_resp.get_json()["default_profile"] == "deep"

    browse_resp = client.get(f"/api/filesystem/browse?path={tmp_path}")
    assert browse_resp.status_code == 200
    assert "current_path" in browse_resp.get_json()

    del_resp = client.post(f"/api/projects/{proj_id}/delete", json={})
    assert del_resp.status_code == 200


def test_new_scan_uploads_zip_slip_rejection_and_dashboard_metrics(client):
    # 1. Multi-file upload scan
    py_payload = io.BytesIO(
        b'import os\nAWS_ACCESS = "AKIAIOSFODNN7EXAMPLE"\nos.system("ls " + user)\n'
    )
    resp = client.post(
        "/api/scans",
        data={
            "source_type": "upload",
            "project_name": "Uploaded App",
            "profile": "standard",
            "background": "false",
            "files": [(py_payload, "app.py")],
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 201
    scan_data = resp.get_json()
    assert scan_data["status"] == "completed"
    assert scan_data["total_findings"] >= 2

    # Metrics & Search reflect real DB scan
    metrics = client.get("/api/dashboard/metrics").get_json()
    assert metrics["kpis"]["total_projects"] == 1
    assert metrics["kpis"]["total_scans"] == 1
    assert metrics["kpis"]["total_vulnerabilities"] >= 2
    assert "Python" in metrics["charts"]["by_language"]["labels"]

    search = client.get("/api/search?q=Uploaded").get_json()
    assert any(item["kind"] == "Project" for item in search["results"])

    # Findings list & details & status change
    findings_html = client.get("/findings").get_data(as_text=True)
    assert "app.py" in findings_html

    # 2. Safe ZIP upload scan
    good_buf = io.BytesIO()
    with zipfile.ZipFile(good_buf, "w") as zf:
        zf.writestr("web.js", 'document.body.innerHTML = userInput;\n')
    good_buf.seek(0)

    zip_resp = client.post(
        "/api/scans",
        data={
            "source_type": "zip",
            "project_name": "Zip Web App",
            "profile": "quick",
            "background": "false",
            "zip_file": (good_buf, "project.zip"),
        },
        content_type="multipart/form-data",
    )
    assert zip_resp.status_code == 201
    assert zip_resp.get_json()["total_findings"] >= 1

    # 3. Malicious Zip Slip archive must be rejected with 400
    evil_buf = io.BytesIO()
    with zipfile.ZipFile(evil_buf, "w") as zf:
        zf.writestr("../../outside.py", "print('evil')\n")
    evil_buf.seek(0)

    evil_resp = client.post(
        "/api/scans",
        data={
            "source_type": "zip",
            "profile": "quick",
            "background": "false",
            "zip_file": (evil_buf, "evil.zip"),
        },
        content_type="multipart/form-data",
    )
    assert evil_resp.status_code == 400
    assert "traversal" in evil_resp.get_json()["error"].lower()

    # 4. Notifications & integrations probe endpoints
    notif_resp = client.get("/api/notifications")
    assert notif_resp.status_code == 200
    assert notif_resp.get_json()["unread_count"] >= 1
    assert client.post("/api/notifications/mark-all-read").status_code == 200

    probe_resp = client.post("/api/integrations/probe")
    assert probe_resp.status_code == 200
    assert len(probe_resp.get_json()["engines"]) == 10


def test_folder_relative_upload_traversal_guard_and_single_local_file_path(client, tmp_path: Path):
    # 1. Nested folder multi-file upload preserves relative paths
    folder_resp = client.post(
        "/api/scans",
        data={
            "source_type": "upload",
            "profile": "standard",
            "background": "false",
            "files": [
                (io.BytesIO(b"eval(user_expr)\n"), "api.py"),
                (io.BytesIO(b'GITHUB_TOKEN=ghp_000000000000000000000000demoToken12\n'), ".env"),
            ],
            "relative_paths": [
                "my_folder/backend/api.py",
                "my_folder/.env",
            ],
        },
        content_type="multipart/form-data",
    )
    assert folder_resp.status_code == 201
    folder_scan = folder_resp.get_json()
    assert folder_scan["total_findings"] >= 2

    findings_html = client.get(f"/findings?project_id={folder_scan['project_id']}").get_data(as_text=True)
    assert "my_folder/backend/api.py" in findings_html

    # 2. Traversal attempt inside relative_paths rejected cleanly with 400
    bad_rel = client.post(
        "/api/scans",
        data={
            "source_type": "upload",
            "profile": "quick",
            "background": "false",
            "files": [(io.BytesIO(b"print('x')\n"), "evil.py")],
            "relative_paths": ["../../outside.py"],
        },
        content_type="multipart/form-data",
    )
    assert bad_rel.status_code == 400

    # 3. Pasting a single local file path into local_path scans it as single_file
    single_target = tmp_path / "standalone_vuln.py"
    single_target.write_text("import os\nos.system('id')\n", encoding="utf-8")
    local_file_resp = client.post(
        "/api/scans",
        data={
            "source_type": "local_path",
            "target_path": str(single_target),
            "profile": "quick",
            "background": "false",
        },
        content_type="multipart/form-data",
    )
    assert local_file_resp.status_code == 201
    assert local_file_resp.get_json()["total_findings"] >= 1

    # 4. Eager in-memory JSON base64 folder upload (used by Drag & Drop / Folder JS)
    import base64

    json_resp = client.post(
        "/api/scans",
        json={
            "source_type": "upload",
            "profile": "standard",
            "background": False,
            "uploaded_files": [
                {
                    "path": "NetSentry/src/app.py",
                    "content_b64": base64.b64encode(b"eval(user_cmd)\n").decode("ascii"),
                },
                {
                    "path": "NetSentry/.env",
                    "content_b64": base64.b64encode(b"AWS_KEY=AKIAIOSFODNN7EXAMPLE\n").decode("ascii"),
                },
            ],
        },
    )
    assert json_resp.status_code == 201
    assert json_resp.get_json()["total_findings"] >= 2

    bad_json = client.post(
        "/api/scans",
        json={
            "source_type": "upload",
            "background": False,
            "uploaded_files": [{"path": "../escape.py", "content_b64": "eD0x"}],
        },
    )
    assert bad_json.status_code == 400

    # 5. Cross-origin browser POST requests rejected with 403 CSRF Origin guard
    csrf_block = client.post(
        "/api/settings/preferences",
        json={"theme": "light"},
        headers={"Origin": "https://evil.example"},
    )
    assert csrf_block.status_code == 403
