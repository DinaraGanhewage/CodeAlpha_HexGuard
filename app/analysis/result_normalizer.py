"""Result normalization, context extraction, secret masking, and remediation enrichment."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from app.analysis.cwe_owasp_catalog import resolve_cwe_and_owasp
from app.analysis.remediation_engine import get_remediation_advice
from app.scanners.base_scanner import RawFinding, extract_line_context
from app.security.secret_masker import mask_text


def normalize_findings(
    raw_findings: Iterable[RawFinding],
    target_dir: Path,
) -> list[RawFinding]:
    """Enrich raw findings with line context, CWE/OWASP mappings, remediation, and secret masking."""
    file_lines_cache: dict[str, list[str]] = {}
    normalized: list[RawFinding] = []

    for finding in raw_findings:
        rel_path = finding.file_path.replace("\\", "/").lstrip("./")
        if rel_path not in file_lines_cache:
            abs_candidate = (target_dir / rel_path).resolve()
            if abs_candidate.is_file():
                try:
                    file_lines_cache[rel_path] = abs_candidate.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                except OSError:
                    file_lines_cache[rel_path] = []
            else:
                file_lines_cache[rel_path] = []

        lines = file_lines_cache[rel_path]
        line_no = max(1, int(finding.line_start or 1))
        snippet, ctx_before, ctx_after = extract_line_context(lines, line_no, radius=3)

        if not finding.code_snippet:
            finding.code_snippet = snippet
        finding.code_snippet = mask_text(finding.code_snippet)
        finding.context_before = mask_text(ctx_before)
        finding.context_after = mask_text(ctx_after)
        finding.file_path = rel_path

        cwe_id, owasp_cat, refs = resolve_cwe_and_owasp(
            finding.cwe_id,
            finding.category,
            finding.owasp_category,
        )
        finding.cwe_id = cwe_id
        finding.owasp_category = owasp_cat

        merged_refs = list(dict.fromkeys([*finding.references, *refs]))
        finding.references = merged_refs

        advice = get_remediation_advice(
            cwe_id=finding.cwe_id,
            category=finding.category,
            language=finding.language,
        )
        if not finding.impact:
            finding.impact = advice.impact
        if not finding.recommendation:
            finding.recommendation = advice.recommendation
        if not finding.secure_code_example:
            finding.secure_code_example = advice.secure_code_example

        finding.description = mask_text(finding.description)
        normalized.append(finding)

    return normalized
