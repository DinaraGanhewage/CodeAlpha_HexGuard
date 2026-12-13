"""Fingerprint and approximate structural matching engine for Scan Comparison."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from app.models.finding import Finding
from app.services.history_service import resolve_scan

_APPROX_LINE_WINDOW = 15
_SEVERITY_WEIGHTS = {
    "Critical": 10,
    "High": 6,
    "Medium": 3,
    "Low": 1,
    "Informational": 0,
}


def _finding_summary(finding: Finding, **extra: Any) -> dict[str, Any]:
    return {
        "id": finding.id,
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "severity": finding.severity,
        "category": finding.category,
        "language": finding.language,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "cwe_id": finding.cwe_id,
        "owasp_category": finding.owasp_category,
        "rule_id": finding.rule_id,
        "scanner_name": finding.scanner_name,
        "provenance": finding.provenance,
        "status": finding.status,
        **extra,
    }


def _match_exact_fingerprints(
    base_findings: list[Finding],
    target_findings: list[Finding],
) -> tuple[list[tuple[Finding, Finding]], list[Finding], list[Finding]]:
    """Pair findings sharing identical stable fingerprints."""
    base_by_fp: dict[str, deque[Finding]] = defaultdict(deque)
    for bf in base_findings:
        base_by_fp[bf.fingerprint].append(bf)

    exact_pairs: list[tuple[Finding, Finding]] = []
    unmatched_target: list[Finding] = []

    for tf in target_findings:
        bucket = base_by_fp.get(tf.fingerprint)
        if bucket:
            bf = bucket.popleft()
            exact_pairs.append((bf, tf))
        else:
            unmatched_target.append(tf)

    unmatched_base = [bf for bucket in base_by_fp.values() for bf in bucket]
    return exact_pairs, unmatched_base, unmatched_target


def _match_approximate_shifted(
    unmatched_base: list[Finding],
    unmatched_target: list[Finding],
) -> tuple[list[tuple[Finding, Finding]], list[Finding], list[Finding]]:
    """Match remaining same-file/same-rule findings whose line numbers shifted."""
    base_by_key: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for bf in unmatched_base:
        base_by_key[(bf.file_path, bf.rule_id)].append(bf)

    approx_pairs: list[tuple[Finding, Finding]] = []
    still_new: list[Finding] = []
    matched_base_ids: set[int] = set()

    for tf in unmatched_target:
        candidates = [
            bf
            for bf in base_by_key.get((tf.file_path, tf.rule_id), [])
            if bf.id not in matched_base_ids
            and abs(bf.line_start - tf.line_start) <= _APPROX_LINE_WINDOW
        ]
        if candidates:
            best = min(candidates, key=lambda bf: abs(bf.line_start - tf.line_start))
            matched_base_ids.add(best.id)
            approx_pairs.append((best, tf))
        else:
            still_new.append(tf)

    still_resolved = [bf for bf in unmatched_base if bf.id not in matched_base_ids]
    return approx_pairs, still_resolved, still_new


def _build_persistent_entries(
    exact_pairs: list[tuple[Finding, Finding]],
    approx_pairs: list[tuple[Finding, Finding]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    persistent: list[dict[str, Any]] = []
    severity_changes: list[dict[str, Any]] = []

    for match_kind, pairs in (("exact", exact_pairs), ("approximate", approx_pairs)):
        for bf, tf in pairs:
            entry = _finding_summary(
                tf,
                match_type=match_kind,
                previous_finding_id=bf.id,
                previous_line=bf.line_start,
                line_delta=tf.line_start - bf.line_start,
                previous_severity=bf.severity,
            )
            persistent.append(entry)
            if bf.severity != tf.severity:
                severity_changes.append(
                    {
                        "title": tf.title,
                        "file_path": tf.file_path,
                        "line_start": tf.line_start,
                        "rule_id": tf.rule_id,
                        "previous_severity": bf.severity,
                        "current_severity": tf.severity,
                        "match_type": match_kind,
                        "finding_id": tf.id,
                    }
                )
    return persistent, severity_changes


def _compute_file_deltas(
    base_findings: list[Finding],
    target_findings: list[Finding],
) -> tuple[list[str], list[str]]:
    base_files = {f.file_path for f in base_findings}
    target_files = {f.file_path for f in target_findings}
    newly_affected = sorted(target_files - base_files)
    fixed_files = sorted(base_files - target_files)
    return newly_affected, fixed_files


def _risk_weight(findings: list[Finding]) -> int:
    return sum(_SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)


def compare_scans(baseline_ref: int | str, target_ref: int | str) -> dict[str, Any]:
    """Compare baseline and target scans of the same project using fingerprint & location matching."""
    base_scan = resolve_scan(baseline_ref)
    target_scan = resolve_scan(target_ref)
    if base_scan is None:
        raise ValueError(f"Baseline scan '{baseline_ref}' not found.")
    if target_scan is None:
        raise ValueError(f"Target scan '{target_ref}' not found.")
    if base_scan.project_id != target_scan.project_id:
        raise ValueError("Scan comparison requires both scans to belong to the same project.")

    base_findings = Finding.query.filter_by(scan_id=base_scan.id).all()
    target_findings = Finding.query.filter_by(scan_id=target_scan.id).all()

    exact_pairs, rem_base, rem_target = _match_exact_fingerprints(base_findings, target_findings)
    approx_pairs, resolved_rows, new_rows = _match_approximate_shifted(rem_base, rem_target)
    persistent, severity_changes = _build_persistent_entries(exact_pairs, approx_pairs)
    newly_affected_files, fixed_files = _compute_file_deltas(base_findings, target_findings)

    base_weight = _risk_weight(base_findings)
    target_weight = _risk_weight(target_findings)
    if base_weight > 0:
        improvement_pct = round(((base_weight - target_weight) / base_weight) * 100.0, 1)
    elif target_weight == 0:
        improvement_pct = 0.0
    else:
        improvement_pct = -100.0

    return {
        "project": target_scan.project,
        "baseline_scan": base_scan,
        "target_scan": target_scan,
        "previous_count": len(base_findings),
        "current_count": len(target_findings),
        "exact_match_count": len(exact_pairs),
        "approximate_match_count": len(approx_pairs),
        "newly_introduced": [_finding_summary(f, match_type="new") for f in new_rows],
        "resolved": [_finding_summary(f, match_type="resolved") for f in resolved_rows],
        "persistent": persistent,
        "severity_changes": severity_changes,
        "newly_affected_files": newly_affected_files,
        "fixed_files": fixed_files,
        "baseline_risk_weight": base_weight,
        "target_risk_weight": target_weight,
        "improvement_pct": improvement_pct,
    }
