"""Phase 3 verification: Python AST SAST, multi-language YAML rules, adapters, normalization, and deduplication."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from app.analysis.cwe_owasp_catalog import resolve_cwe_and_owasp
from app.analysis.file_detector import discover_files
from app.analysis.finding_deduplicator import deduplicate_findings
from app.analysis.result_normalizer import normalize_findings
from app.analysis.risk_calculator import compute_risk_score
from app.analysis.rule_manager import RuleValidationError, validate_custom_rule_yaml
from app.scanners.bandit_scanner import BanditScanner
from app.scanners.base_scanner import RawFinding
from app.scanners.builtin_sast_scanner import HexGuardBuiltinScanner
from app.scanners.semgrep_scanner import SemgrepScanner
from app.security.subprocess_guard import CommandResult


def test_builtin_sast_detects_python_and_multilanguage_vulnerabilities(tmp_path: Path):
    (tmp_path / "vuln.py").write_text(
        'import os, pickle, subprocess, hashlib, random, tempfile, requests, yaml\n'
        'DEBUG = True\n'
        'def bad(cursor, user, host, data, raw_yaml):\n'
        '    cursor.execute(f"SELECT * FROM users WHERE name = \'{user}\'")\n'
        '    subprocess.run("ping -c 1 " + host, shell=True)\n'
        '    eval(user)\n'
        '    pickle.loads(data)\n'
        '    yaml.load(raw_yaml)\n'
        '    h = hashlib.md5(user.encode()).hexdigest()\n'
        '    tok = random.randint(1000, 9999)\n'
        '    requests.get("https://example.com", verify=False)\n'
        '    p = tempfile.mktemp()\n'
        '    os.chmod(p, 0o777)\n',
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const { exec } = require("child_process");\n'
        'db.query(`SELECT * FROM items WHERE id = ${req.params.id}`);\n'
        'exec("ls " + userDir);\n'
        'document.getElementById("out").innerHTML = payload;\n'
        'const token = Math.random().toString(36);\n',
        encoding="utf-8",
    )
    (tmp_path / "Main.java").write_text(
        'stmt.executeQuery("SELECT * FROM users WHERE id=" + userId);\n'
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n',
        encoding="utf-8",
    )
    (tmp_path / "mem.c").write_text(
        '#include <string.h>\n'
        'void copy(char *src) { char dst[16]; strcpy(dst, src); }\n',
        encoding="utf-8",
    )
    (tmp_path / "Vault.sol").write_text(
        'pragma solidity ^0.8.0;\n'
        'contract Vault { function auth() public { require(tx.origin == msg.sender); } }\n',
        encoding="utf-8",
    )

    files = discover_files(tmp_path)
    scanner = HexGuardBuiltinScanner()
    res = scanner.scan(tmp_path, files)
    assert res.succeeded

    rule_ids = {f.rule_id for f in res.findings}
    assert "HG-PY-SQLI-001" in rule_ids
    assert "HG-PY-CMDI-002" in rule_ids
    assert "HG-PY-CODEI-001" in rule_ids
    assert "HG-PY-DESER-001" in rule_ids
    assert "HG-PY-YAML-001" in rule_ids
    assert "HG-PY-CRYPTO-001" in rule_ids
    assert "HG-PY-PRNG-001" in rule_ids
    assert "HG-PY-TLS-001" in rule_ids
    assert "HG-PY-TEMP-001" in rule_ids
    assert "HG-PY-PERM-001" in rule_ids
    assert "HG-PY-DEBUG-001" in rule_ids
    assert "HG-JS-SQLI-001" in rule_ids
    assert "HG-JS-CMDI-001" in rule_ids
    assert "HG-JS-XSS-001" in rule_ids
    assert "HG-JS-PRNG-001" in rule_ids
    assert "HG-JAVA-SQLI-001" in rule_ids
    assert "HG-JAVA-XXE-001" in rule_ids
    assert "HG-C-MEM-001" in rule_ids
    assert "HG-SOL-AUTH-001" in rule_ids

    normalized = normalize_findings(res.findings, tmp_path)
    py_sqli = next(f for f in normalized if f.rule_id == "HG-PY-SQLI-001")
    assert py_sqli.cwe_id == "CWE-89"
    assert py_sqli.owasp_category == "A03:2021 - Injection"
    assert py_sqli.secure_code_example is not None
    assert "cursor.execute" in py_sqli.secure_code_example
    assert py_sqli.context_before is not None

    score, tier = compute_risk_score(normalized)
    assert score > 50.0
    assert tier in {"High", "Critical"}


def test_custom_rule_validation_and_redos_protection():
    valid_yaml = """
rule_id: CUSTOM-PY-PRINT-001
name: Custom Debug Print
languages: [Python]
category: Insecure Coding
severity: Low
confidence: Medium
cwe_id: CWE-209
pattern: "\\\\bprint\\\\s*\\\\("
description: Avoid debug print statements.
"""
    rule = validate_custom_rule_yaml(valid_yaml)
    assert rule.rule_id == "CUSTOM-PY-PRINT-001"

    bad_redos = """
rule_id: CUSTOM-BAD-REGEX
name: ReDoS Rule
languages: [Python]
category: Insecure Coding
severity: Low
pattern: "(a+)+$"
"""
    with pytest.raises(RuleValidationError):
        validate_custom_rule_yaml(bad_redos)

    with pytest.raises(RuleValidationError):
        validate_custom_rule_yaml("rule_id: BAD\nname: X\nseverity: Extreme\npattern: abc")


def test_deduplication_and_cwe_mapping():
    cwe, owasp, refs = resolve_cwe_and_owasp("89", "Injection")
    assert cwe == "CWE-89"
    assert "A03:2021" in owasp
    assert any("89.html" in r for r in refs)

    f1 = RawFinding(
        title="SQLi A",
        category="Injection",
        severity="Medium",
        confidence="Medium",
        language="Python",
        file_path="app.py",
        line_start=12,
        line_end=12,
        code_snippet='cursor.execute("SELECT " + x)',
        cwe_id="CWE-89",
        scanner_name="hexguard-builtin",
        rule_id="HG-PY-SQLI-001",
    )
    f2 = RawFinding(
        title="SQLi B",
        category="Injection",
        severity="Critical",
        confidence="High",
        language="Python",
        file_path="app.py",
        line_start=12,
        line_end=12,
        code_snippet='cursor.execute("SELECT " + x)',
        cwe_id="CWE-89",
        scanner_name="bandit",
        rule_id="B608",
    )
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    merged, fp = deduped[0]
    assert merged.severity == "Critical"
    assert "bandit" in merged.scanner_name
    assert len(fp) == 32


def test_external_adapters_handle_missing_and_json_parsing(tmp_path: Path):
    # Verify missing binary reports cleanly without raising or faking findings
    with patch("app.scanners.semgrep_scanner.locate_executable", return_value=None):
        res = SemgrepScanner().scan(tmp_path, [])
        assert not res.succeeded
        assert res.findings == []
        assert "not installed" in (res.error_message or "").lower()

    # Verify Bandit adapter parses realistic Bandit JSON output
    (tmp_path / "test.py").write_text("import pickle\npickle.loads(x)\n", encoding="utf-8")
    files = discover_files(tmp_path)
    fake_bandit_json = (
        '{"results": [{"filename": "'
        + (tmp_path / "test.py").as_posix()
        + '", "issue_cwe": {"id": 502}, "line_number": 2, "line_range": [2], '
        '"issue_severity": "MEDIUM", "issue_confidence": "HIGH", '
        '"test_id": "B301", "test_name": "blacklist", "issue_text": "Unsafe pickle", "code": "pickle.loads(x)"}], "errors": []}'
    )
    with patch("app.scanners.bandit_scanner.locate_executable", return_value="bandit"), patch(
        "app.scanners.bandit_scanner.run_safe_command",
        return_value=CommandResult(("bandit",), 1, fake_bandit_json, ""),
    ):
        bres = BanditScanner().scan(tmp_path, files)
        assert bres.succeeded
        assert len(bres.findings) == 1
        assert bres.findings[0].cwe_id == "CWE-502"
        assert bres.findings[0].file_path == "test.py"
