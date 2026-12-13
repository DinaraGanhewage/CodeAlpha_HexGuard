"""Phase 4 verification: Secrets masking, 18 SCA manifest parsers, Vulnerable vs Outdated, SBOM, and IaC config checks."""

from __future__ import annotations

import json
from pathlib import Path

from app.analysis.file_detector import discover_files
from app.scanners.builtin_secrets_scanner import HexGuardSecretsScanner
from app.scanners.config_analyzer import HexGuardConfigScanner
from app.scanners.dependency_analyzer import HexGuardSCAScanner, generate_sbom


def test_secrets_scanner_detects_and_masks_values(tmp_path: Path):
    aws_val = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_val = "ghp_" + "1234567890abcdefghijklmno"
    db_pass = "SuperSecretDbPass99"
    (tmp_path / "secrets.py").write_text(
        f'AWS_KEY = "{aws_val}"\n'
        f'GH_TOKEN = "{gh_val}"\n'
        f'DB_URL = "postgresql://admin:{db_pass}@db.local:5432/app"\n'
        'API_KEY = "changeme"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env.production").write_text(
        "SECRET_SIGNING_KEY=ProdSigningKeyValue987654\n",
        encoding="utf-8",
    )

    files = discover_files(tmp_path)
    res = HexGuardSecretsScanner().scan(tmp_path, files)
    assert res.succeeded
    assert len(res.findings) >= 4
    for finding in res.findings:
        assert finding.is_secret is True
        assert aws_val not in finding.code_snippet
        assert gh_val not in finding.code_snippet
        assert db_pass not in finding.code_snippet
        assert "ProdSigningKeyValue987654" not in finding.code_snippet
        assert "changeme" not in finding.code_snippet  # placeholder ignored


def test_sca_parsers_vulnerable_vs_outdated_and_sbom(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\nclick==8.0.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["flask>=2.0.0"]\n', encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"lodash": "4.17.20", "react": "18.2.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4.17.20"}},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/minimist": {"version": "1.2.5"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text("module demo\nrequire golang.org/x/crypto v0.14.0\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nserde = "1.0.200"\n', encoding="utf-8")
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    (tmp_path / "Gemfile").write_text("gem 'rails', '7.1.0'\n", encoding="utf-8")
    (tmp_path / "composer.json").write_text('{"require": {"symfony/http-foundation": "6.4.0"}}', encoding="utf-8")

    files = discover_files(tmp_path)
    res = HexGuardSCAScanner().scan(tmp_path, files)
    assert res.succeeded
    assert len(res.dependencies) >= 9

    pyyaml_dep = next(d for d in res.dependencies if d.package_name == "pyyaml")
    assert pyyaml_dep.is_vulnerable is True
    assert "CVE-2020-14343" in pyyaml_dep.cve_ids

    click_dep = next(d for d in res.dependencies if d.package_name == "click")
    assert click_dep.is_vulnerable is False
    assert click_dep.is_outdated is True

    minimist_dep = next(d for d in res.dependencies if d.package_name == "minimist")
    assert minimist_dep.dependency_scope == "transitive"
    assert minimist_dep.is_vulnerable is True

    cdx = generate_sbom(res.dependencies, "DemoApp", "cyclonedx")
    assert cdx["bomFormat"] == "CycloneDX"
    assert len(cdx["components"]) == len(res.dependencies)

    spdx = generate_sbom(res.dependencies, "DemoApp", "spdx")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == len(res.dependencies)


def test_config_analyzer_detects_docker_k8s_terraform_web_issues(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\nUSER root\nRUN chmod 777 /app\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  api:\n    image: app:1\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
        "      hostNetwork: true\n      containers:\n        - name: web\n"
        "          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: true\n",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "sg" {\n  ingress { cidr_blocks = ["0.0.0.0/0"] }\n}\n'
        'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text(
        "server {\n  listen 80;\n  autoindex on;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n",
        encoding="utf-8",
    )

    files = discover_files(tmp_path)
    res = HexGuardConfigScanner().scan(tmp_path, files)
    assert res.succeeded
    rule_ids = {f.rule_id for f in res.findings}
    assert "HG-CFG-DOCKER-001" in rule_ids
    assert "HG-CFG-DOCKER-002" in rule_ids
    assert "HG-CFG-DOCKER-004" in rule_ids
    assert "HG-CFG-COMPOSE-001" in rule_ids
    assert "HG-CFG-COMPOSE-003" in rule_ids
    assert "HG-CFG-K8S-001" in rule_ids
    assert "HG-CFG-K8S-003" in rule_ids
    assert "HG-CFG-K8S-004" in rule_ids
    assert "HG-CFG-IAC-001" in rule_ids
    assert "HG-CFG-IAC-002" in rule_ids
    assert "HG-CFG-WEB-001" in rule_ids
    assert "HG-CFG-WEB-002" in rule_ids
