"""Stable finding fingerprinting and cross-scanner deduplication."""

from __future__ import annotations

import hashlib
import re

from app.scanners.base_scanner import RawFinding

_SEVERITY_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}
_CONFIDENCE_RANK = {
    "High": 3,
    "Medium": 2,
    "Low": 1,
}


def compute_finding_fingerprint(finding: RawFinding) -> str:
    """Compute a deterministic fingerprint resilient to minor whitespace edits."""
    norm_code = re.sub(r"\s+", " ", (finding.code_snippet or "").strip())
    key_basis = finding.cwe_id or finding.category
    raw = f"{finding.file_path}|{key_basis}|{norm_code}|{finding.line_start}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def compute_stable_match_key(finding: RawFinding) -> str:
    """Compute a line-independent match key used for historical comparison across code shifts."""
    norm_code = re.sub(r"\s+", " ", (finding.code_snippet or "").strip())
    key_basis = finding.cwe_id or finding.rule_id
    raw = f"{finding.file_path}|{key_basis}|{norm_code}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def deduplicate_findings(findings: list[RawFinding]) -> list[tuple[RawFinding, str]]:
    """Deduplicate overlapping findings across scanners within a +/-2 line window.

    Returns a list of (merged_finding, stable_fingerprint) tuples.
    """
    deduped: list[RawFinding] = []

    for candidate in findings:
        merged = False
        cand_key = candidate.cwe_id or candidate.category

        for existing in deduped:
            if existing.file_path != candidate.file_path:
                continue
            existing_key = existing.cwe_id or existing.category
            if existing_key != cand_key:
                continue
            if abs(existing.line_start - candidate.line_start) > 2:
                continue

            # Merge candidate into existing highest-priority entry
            if _SEVERITY_RANK.get(candidate.severity, 0) > _SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = candidate.severity
            if _CONFIDENCE_RANK.get(candidate.confidence, 0) > _CONFIDENCE_RANK.get(existing.confidence, 0):
                existing.confidence = candidate.confidence
            if candidate.scanner_name not in existing.scanner_name:
                existing.scanner_name = f"{existing.scanner_name}, {candidate.scanner_name}"
            if len(candidate.description) > len(existing.description):
                existing.description = candidate.description
            if candidate.references:
                existing.references = list(dict.fromkeys([*existing.references, *candidate.references]))
            merged = True
            break

        if not merged:
            deduped.append(candidate)

    return [(item, compute_finding_fingerprint(item)) for item in deduped]
