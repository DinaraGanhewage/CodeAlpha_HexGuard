"""Phase 2 verification: File/binary detection, multi-language classification, and honest coverage."""

from __future__ import annotations

from pathlib import Path

from app.analysis import (
    COVERAGE_FAILED,
    COVERAGE_FULL,
    COVERAGE_PARTIAL,
    COVERAGE_UNSUPPORTED,
    discover_files,
    evaluate_file_coverage,
    inspect_file,
    list_supported_languages,
    summarize_project_languages,
)


def test_binary_detection_and_exclusions(tmp_path: Path):
    # Ignored directory should be skipped
    ignored = tmp_path / "node_modules" / "pkg"
    ignored.mkdir(parents=True)
    (ignored / "index.js").write_text("console.log(1);\n", encoding="utf-8")

    # PNG binary signature without .png extension
    blob = tmp_path / "mystery_payload"
    blob.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

    # Normal Python file
    py_file = tmp_path / "app.py"
    py_file.write_text("print('hello')\n", encoding="utf-8")

    discovered = discover_files(tmp_path)
    rel_paths = {f.relative_path for f in discovered}
    assert "node_modules/pkg/index.js" not in rel_paths
    assert "app.py" in rel_paths
    assert "mystery_payload" in rel_paths

    blob_info = next(f for f in discovered if f.relative_path == "mystery_payload")
    assert blob_info.is_binary is True
    cov = evaluate_file_coverage(blob_info)
    assert cov.language == "Binary"
    assert cov.coverage_status == COVERAGE_UNSUPPORTED


def test_oversized_file_marked_failed(tmp_path: Path):
    big = tmp_path / "huge.py"
    big.write_text("a = 1\n" * 200, encoding="utf-8")
    info = inspect_file(big, tmp_path, max_file_bytes=100)
    assert info.is_oversized is True
    cov = evaluate_file_coverage(info)
    assert cov.coverage_status == COVERAGE_FAILED


def test_multilanguage_config_and_manifest_detection(tmp_path: Path):
    samples = {
        "main.py": "import os\nprint(os.name)\n",
        "web/app.tsx": "export const App = () => <div />;\n",
        "native/mod.c": "#include <stdio.h>\nint main() { return 0; }\n",
        "native/header.h": "namespace hex { class Guard {}; }\n",
        "native/c_only.h": "int add(int a, int b);\n",
        "contracts/Vault.sol": "pragma solidity ^0.8.0;\ncontract Vault {}\n",
        "scripts/deploy": "#!/usr/bin/env bash\necho deploying\n",
        "scripts/setup.ps1": "Write-Output 'ok'\n",
        "infra/Dockerfile": "FROM python:3.13-slim\n",
        "infra/k8s.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
        "infra/compose.yml": "services:\n  api:\n    image: python:3.13\n",
        "infra/main.tf": 'resource "aws_s3_bucket" "b" {}\n',
        "infra/nginx.conf": "server {\n  listen 80;\n}\n",
        ".env.production": "DEBUG=false\n",
        "requirements.txt": "flask==3.1.0\n",
        "package.json": '{"name": "demo", "dependencies": {"express": "4.19.2"}}\n',
        "go.mod": "module example.com/demo\n\ngo 1.22\n",
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion></project>\n",
        "notes.unknownext": "arbitrary plain notes\n",
    }

    for rel, content in samples.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    discovered = discover_files(tmp_path)
    by_path = {f.relative_path: evaluate_file_coverage(f) for f in discovered}

    assert by_path["main.py"].language == "Python"
    assert by_path["web/app.tsx"].language == "TSX"
    assert by_path["native/mod.c"].language == "C"
    assert by_path["native/header.h"].language == "C++"
    assert by_path["native/c_only.h"].language == "C"
    assert by_path["contracts/Vault.sol"].language == "Solidity"
    assert by_path["scripts/deploy"].language == "Bash"
    assert by_path["scripts/setup.ps1"].language == "PowerShell"
    assert by_path["infra/Dockerfile"].language == "Dockerfile"
    assert by_path["infra/k8s.yaml"].language == "Kubernetes"
    assert by_path["infra/compose.yml"].language == "Docker Compose"
    assert by_path["infra/main.tf"].language == "Terraform"
    assert by_path["infra/nginx.conf"].language == "Web Server Config"
    assert by_path[".env.production"].language == "Environment"
    assert by_path["requirements.txt"].language == "requirements.txt"
    assert by_path["package.json"].language == "package.json"
    assert by_path["go.mod"].language == "go.mod"
    assert by_path["Cargo.toml"].language == "Cargo.toml"
    assert by_path["pom.xml"].language == "pom.xml"
    assert by_path["notes.unknownext"].language == "Unsupported"
    assert by_path["notes.unknownext"].coverage_status == COVERAGE_UNSUPPORTED

    # Honest coverage: built-in only gives Partial for Python; adding bandit upgrades Python to Full
    assert by_path["main.py"].coverage_status == COVERAGE_PARTIAL
    py_info = next(f for f in discovered if f.relative_path == "main.py")
    full_cov = evaluate_file_coverage(
        py_info,
        available_engines=("hexguard-builtin", "hexguard-secrets", "bandit"),
    )
    assert full_cov.coverage_status == COVERAGE_FULL

    summary = summarize_project_languages(discovered)
    assert "Python" in summary
    assert "Kubernetes" in summary
    assert len(list_supported_languages()) >= 55
