"""Project and scan risk score calculator."""

from __future__ import annotations

from typing import Iterable, Any

_SEVERITY_WEIGHTS: dict[str, float] = {
    "Critical": 20.0,
    "High": 10.0,
    "Medium": 4.0,
    "Low": 1.5,
    "Informational": 0.25,
}
_IGNORED_STATUSES = {"Resolved", "False Positive", "Accepted Risk"}


def compute_risk_score(findings: Iterable[Any]) -> tuple[float, str]:
    """Compute a bounded 0-100 risk score and risk tier from active findings."""
    total_points = 0.0
    for item in findings:
        status = getattr(item, "status", None) or (item.get("status") if isinstance(item, dict) else "New")
        if status in _IGNORED_STATUSES:
            continue
        severity = getattr(item, "severity", None) or (
            item.get("severity") if isinstance(item, dict) else "Informational"
        )
        total_points += _SEVERITY_WEIGHTS.get(severity, 1.0)

    # Smooth asymptotic curve capped at 100
    score = round(min(100.0, total_points * (100.0 / (total_points + 40.0)) if total_points > 0 else 0.0), 1)
    if score >= 75.0:
        tier = "Critical"
    elif score >= 50.0:
        tier = "High"
    elif score >= 25.0:
        tier = "Medium"
    elif score > 0.0:
        tier = "Low"
    else:
        tier = "Minimal"
    return score, tier
