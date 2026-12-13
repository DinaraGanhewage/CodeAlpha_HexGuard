"""Manual code review checklist and reviewer finding service."""

from __future__ import annotations

import hashlib

from typing import Any

from app.analysis.cwe_owasp_catalog import resolve_cwe_and_owasp
from app.extensions import db
from app.models.base import utc_now
from app.models.finding import Finding
from app.models.manual_review import ManualReview
from app.security.secret_masker import mask_text
from app.services.audit_service import record_audit_log
from app.services.project_service import recalculate_project_risk
from app.services.settings_service import get_default_reviewer

MANUAL_REVIEW_CHECKLIST: tuple[dict[str, str], ...] = (
    {"domain": "Input validation", "guidance": "Verify allowlists, bounds, and canonicalization for all external inputs."},
    {"domain": "Authentication", "guidance": "Verify password policies, MFA enforcement, and credential checks."},
    {"domain": "Authorization", "guidance": "Verify server-side object/role access checks on every protected route."},
    {"domain": "Session management", "guidance": "Check session rotation, expiration, and HttpOnly/Secure/SameSite cookie flags."},
    {"domain": "Database query safety", "guidance": "Confirm parameterized queries and ORM safe bindings across data access layers."},
    {"domain": "Output encoding", "guidance": "Verify contextual HTML/JS/URL encoding to eliminate XSS sinks."},
    {"domain": "File handling", "guidance": "Inspect upload restrictions, path containment, and temporary file creation."},
    {"domain": "Error handling", "guidance": "Confirm generic user error responses and safe exception logging."},
    {"domain": "Cryptographic practices", "guidance": "Verify strong ciphers (AES-GCM), modern hashes (Argon2/scrypt/SHA-256), and TLS validation."},
    {"domain": "Secrets management", "guidance": "Ensure no embedded keys/credentials and verify rotation/vault usage."},
    {"domain": "Dependency security", "guidance": "Review third-party libraries, lockfiles, and transitive risk."},
    {"domain": "Logging practices", "guidance": "Ensure security events are logged without leaking tokens, passwords, or PII."},
    {"domain": "Configuration security", "guidance": "Audit debug flags, CORS, headers, containers, and IaC least-privilege settings."},
)

_REVIEW_STATUS_REVIEWED = "Reviewed"
_REVIEW_STATUS_CONFIRMED = "Issue Confirmed"
_REVIEW_STATUS_PASSED = "Passed"
VALID_REVIEW_STATUSES = {"Pending", "In Review", _REVIEW_STATUS_REVIEWED, _REVIEW_STATUS_CONFIRMED, _REVIEW_STATUS_PASSED}


def list_manual_reviews(
    *,
    project_id: int | None = None,
    status: str | None = None,
    domain: str | None = None,
) -> list[ManualReview]:
    """List manual review entries filtered by project, status, or checklist domain."""
    query = ManualReview.query
    if project_id is not None:
        query = query.filter(ManualReview.project_id == project_id)
    if status:
        query = query.filter(ManualReview.review_status == status)
    if domain:
        query = query.filter(ManualReview.checklist_domain == domain)
    return query.order_by(ManualReview.created_at.desc()).all()


def _create_linked_manual_finding(review: ManualReview, scan_id: int, language: str) -> int:
    fp_basis = (
        f"manual|{review.project_id}|{review.file_path or 'general'}"
        f"|{review.line_number or 1}|{review.title}"
    )
    fingerprint = hashlib.sha256(fp_basis.encode("utf-8")).hexdigest()[:32]
    finding = Finding(
        fingerprint=fingerprint,
        project_id=review.project_id,
        scan_id=scan_id,
        title=review.title,
        category=review.checklist_domain,
        severity=review.severity,
        confidence="High",
        language=language,
        file_path=review.file_path or "manual-review",
        line_start=int(review.line_number or 1),
        line_end=int(review.line_number or 1),
        code_snippet=review.evidence_snippet,
        cwe_id=review.cwe_id,
        owasp_category=review.owasp_category,
        scanner_name="manual-reviewer",
        rule_id="HG-MANUAL-REVIEW",
        provenance="manual",
        description=review.technical_explanation,
        recommendation=review.recommendation,
        reviewer_notes=review.reviewer_comments,
        status="Open",
    )
    db.session.add(finding)
    db.session.flush()
    return finding.id


def create_manual_review(
    *,
    project_id: int,
    checklist_domain: str,
    title: str,
    severity: str = "Medium",
    scan_id: int | None = None,
    file_path: str | None = None,
    line_number: int | None = None,
    technical_explanation: str = "",
    recommendation: str = "",
    cwe_id: str | None = None,
    review_status: str = "Reviewed",
    **extras: Any,
) -> ManualReview:
    """Create a manual inspection finding/checklist record clearly marked provenance='manual'."""
    if review_status not in VALID_REVIEW_STATUSES:
        raise ValueError(f"Invalid manual review status '{review_status}'")

    reviewer = get_default_reviewer()
    norm_cwe, owasp_cat, _refs = resolve_cwe_and_owasp(cwe_id, checklist_domain)
    evidence_snippet: str | None = extras.get("evidence_snippet")
    reviewer_comments: str | None = extras.get("reviewer_comments")
    is_done = review_status in {_REVIEW_STATUS_REVIEWED, _REVIEW_STATUS_CONFIRMED, _REVIEW_STATUS_PASSED}

    review = ManualReview(
        project_id=project_id,
        scan_id=scan_id,
        reviewer_id=reviewer.id,
        checklist_domain=checklist_domain,
        title=title.strip()[:255],
        severity=severity,
        file_path=file_path.replace("\\", "/") if file_path else None,
        line_number=line_number,
        evidence_snippet=mask_text(evidence_snippet) if evidence_snippet else None,
        technical_explanation=mask_text(technical_explanation),
        recommendation=mask_text(recommendation),
        reviewer_comments=mask_text(reviewer_comments) if reviewer_comments else None,
        review_status=review_status,
        cwe_id=norm_cwe,
        owasp_category=owasp_cat,
        reviewed_at=utc_now() if is_done else None,
    )

    if (
        bool(extras.get("create_finding", True))
        and scan_id is not None
        and review_status in {_REVIEW_STATUS_REVIEWED, _REVIEW_STATUS_CONFIRMED}
    ):
        review.linked_finding_id = _create_linked_manual_finding(
            review, scan_id, str(extras.get("language") or "Manual Review")
        )

    db.session.add(review)
    db.session.commit()

    if review.linked_finding_id is not None:
        recalculate_project_risk(project_id)

    record_audit_log(
        action="manual_review_recorded",
        entity_type="manual_review",
        entity_id=review.id,
        project_id=project_id,
        actor=reviewer.username,
        summary=f"Recorded manual review '{review.title}' ({review_status})",
    )
    return review


def update_manual_review(
    review_id: int,
    *,
    review_status: str | None = None,
    reviewer_comments: str | None = None,
    recommendation: str | None = None,
) -> ManualReview | None:
    """Update status or comments on a manual review record."""
    review = db.session.get(ManualReview, review_id)
    if review is None:
        return None
    if review_status is not None:
        if review_status not in VALID_REVIEW_STATUSES:
            raise ValueError(f"Invalid review status '{review_status}'")
        review.review_status = review_status
        if review_status in {_REVIEW_STATUS_REVIEWED, _REVIEW_STATUS_CONFIRMED, _REVIEW_STATUS_PASSED}:
            review.reviewed_at = utc_now()
    if reviewer_comments is not None:
        review.reviewer_comments = mask_text(reviewer_comments)
    if recommendation is not None:
        review.recommendation = mask_text(recommendation)
    db.session.commit()
    return review
