"""Interactive Security Operations routes: Findings, Manual Review, SCA, Secrets, Config, Rules."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    jsonify,
    render_template,
    request,
)

from app.analysis.rule_manager import RuleValidationError
from app.extensions import db
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.scanner import ScannerEngine, ScannerRule
from app.scanners.dependency_analyzer import generate_sbom
from app.services import (
    audit_service,
    finding_service,
    manual_review_service,
    project_service,
    rule_service,
    settings_service,
)

operations_bp = Blueprint("operations", __name__)


def _parse_int_arg(raw: str | None) -> int | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


def _safe_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        loaded = json.loads(raw)
        return [str(x) for x in loaded] if isinstance(loaded, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def _get_finding_filter_facets() -> tuple[list[str], list[str]]:
    langs = sorted(
        {
            row[0]
            for row in db.session.query(Finding.language).distinct().all()
            if row[0]
        }
    )
    cats = sorted(
        {
            row[0]
            for row in db.session.query(Finding.category).distinct().all()
            if row[0]
        }
    )
    return langs, cats


# ---------------------------------------------------------------------------
# Security Findings & Triage
# ---------------------------------------------------------------------------


@operations_bp.get("/findings")
def findings_page():
    """Render filterable, sortable, paginated Security Findings center."""
    pref = settings_service.get_user_preferences()
    proj_id = _parse_int_arg(request.args.get("project_id"))
    sev = request.args.get("severity") or None
    lang = request.args.get("language") or None
    cat = request.args.get("category") or None
    status = request.args.get("status") or None
    provenance = request.args.get("provenance") or None
    sort_by = request.args.get("sort_by") or "severity"
    search = request.args.get("search") or None
    page = _parse_int_arg(request.args.get("page")) or 1
    per_page = _parse_int_arg(request.args.get("per_page")) or pref.items_per_page

    result = finding_service.list_findings(
        project_id=proj_id,
        severity=sev,
        language=lang,
        category=cat,
        status=status,
        provenance=provenance,
        search=search,
        sort_by=sort_by,
        page=page,
        per_page=per_page,
    )
    languages, categories = _get_finding_filter_facets()
    return render_template(
        "findings.html",
        active_nav="findings",
        result=result,
        projects=project_service.list_projects(),
        languages=languages,
        categories=categories,
        valid_statuses=finding_service.VALID_FINDING_STATUSES,
        filters={
            "project_id": proj_id,
            "severity": sev or "",
            "language": lang or "",
            "category": cat or "",
            "status": status or "",
            "provenance": provenance or "",
            "sort_by": sort_by,
            "search": search or "",
        },
    )


@operations_bp.get("/findings/<int:finding_id>")
def finding_detail_page(finding_id: int):
    """Render full technical breakdown, secure code comparison, and status history."""
    finding = finding_service.get_finding_detail(finding_id)
    if finding is None:
        abort(404)
    references = _safe_json_list(finding.references_json)
    history = list(reversed(finding.status_history)) if finding.status_history else []
    return render_template(
        "finding_details.html",
        active_nav="findings",
        finding=finding,
        references=references,
        status_history=history,
        valid_statuses=finding_service.VALID_FINDING_STATUSES,
    )


@operations_bp.post("/api/findings/<int:finding_id>/status")
def api_update_finding_status(finding_id: int):
    """Transition status on a single finding with history & audit logging."""
    data = request.get_json(silent=True) or request.form
    try:
        finding = finding_service.update_finding_status(
            finding_id,
            str(data.get("status") or "Open"),
            reason=data.get("reason"),
            note=data.get("note"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if finding is None:
        return jsonify({"error": "Finding not found"}), 404
    return jsonify({"id": finding.id, "status": finding.status})


@operations_bp.post("/api/findings/bulk-status")
def api_bulk_finding_status():
    """Update status for multiple selected finding IDs at once."""
    data = request.get_json(silent=True) or {}
    raw_ids = data.get("finding_ids") or []
    new_status = str(data.get("status") or "").strip()
    reason = data.get("reason")
    note = data.get("note")

    if not isinstance(raw_ids, list) or not raw_ids:
        return jsonify({"error": "Select at least one finding."}), 400

    updated: list[int] = []
    for raw_id in raw_ids:
        fid = _parse_int_arg(str(raw_id))
        if fid is None:
            continue
        try:
            row = finding_service.update_finding_status(
                fid,
                new_status,
                reason=reason,
                note=note,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if row is not None:
            updated.append(row.id)

    return jsonify({"updated_count": len(updated), "updated_ids": updated, "status": new_status})


# ---------------------------------------------------------------------------
# Secrets Scanner & Configuration Security
# ---------------------------------------------------------------------------


@operations_bp.get("/secrets")
def secrets_page():
    """Dedicated Secrets Scanner center with masked evidence and triage filters."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    sev = request.args.get("severity") or None
    status = request.args.get("status") or None
    result = finding_service.list_findings(
        project_id=proj_id,
        severity=sev,
        status=status,
        is_secret=True,
        per_page=100,
    )
    return render_template(
        "secrets.html",
        active_nav="secrets",
        findings=result["items"],
        total=result["total"],
        projects=project_service.list_projects(),
        valid_statuses=finding_service.VALID_FINDING_STATUSES,
        filters={"project_id": proj_id, "severity": sev or "", "status": status or ""},
    )


@operations_bp.get("/configuration")
def configuration_page():
    """Dedicated Configuration & Infrastructure Security review center."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    sev = request.args.get("severity") or None
    status = request.args.get("status") or None
    result = finding_service.list_findings(
        project_id=proj_id,
        severity=sev,
        status=status,
        is_config_issue=True,
        per_page=100,
    )
    return render_template(
        "configuration.html",
        active_nav="configuration",
        findings=result["items"],
        total=result["total"],
        projects=project_service.list_projects(),
        valid_statuses=finding_service.VALID_FINDING_STATUSES,
        filters={"project_id": proj_id, "severity": sev or "", "status": status or ""},
    )


# ---------------------------------------------------------------------------
# Dependency Security (SCA & SBOM)
# ---------------------------------------------------------------------------


def _query_dependencies(
    project_id: int | None,
    ecosystem: str | None,
    view_tab: str,
) -> tuple[list[Dependency], dict[str, int]]:
    base_q = Dependency.query
    if project_id is not None:
        base_q = base_q.filter(Dependency.project_id == project_id)
    if ecosystem:
        base_q = base_q.filter(Dependency.ecosystem == ecosystem)

    all_rows = base_q.order_by(Dependency.is_vulnerable.desc(), Dependency.package_name.asc()).all()
    counts = {
        "total": len(all_rows),
        "vulnerable": sum(1 for d in all_rows if d.is_vulnerable),
        "outdated_only": sum(1 for d in all_rows if not d.is_vulnerable and d.is_outdated),
        "current": sum(1 for d in all_rows if not d.is_vulnerable and not d.is_outdated),
    }

    if view_tab == "vulnerable":
        filtered = [d for d in all_rows if d.is_vulnerable]
    elif view_tab == "outdated":
        filtered = [d for d in all_rows if not d.is_vulnerable and d.is_outdated]
    else:
        filtered = all_rows
    return filtered, counts


@operations_bp.get("/dependencies")
def dependencies_page():
    """Render SCA module cleanly separating vulnerable vs. outdated-only packages."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    ecosystem = request.args.get("ecosystem") or None
    view_tab = (request.args.get("view") or "all").lower()
    if view_tab not in {"all", "vulnerable", "outdated"}:
        view_tab = "all"

    deps, counts = _query_dependencies(proj_id, ecosystem, view_tab)
    ecosystems = sorted(
        {row[0] for row in db.session.query(Dependency.ecosystem).distinct().all() if row[0]}
    )
    dep_views = [
        {
            "obj": d,
            "cves": _safe_json_list(d.cve_ids_json),
        }
        for d in deps[:300]
    ]
    return render_template(
        "dependencies.html",
        active_nav="dependencies",
        dependencies=dep_views,
        counts=counts,
        view_tab=view_tab,
        projects=project_service.list_projects(),
        ecosystems=ecosystems,
        filters={"project_id": proj_id, "ecosystem": ecosystem or ""},
    )


@operations_bp.get("/api/dependencies/sbom")
def api_dependencies_sbom():
    """Generate and download a CycloneDX 1.5 or SPDX 2.3 SBOM."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    sbom_format = (request.args.get("format") or "cyclonedx").lower()
    if sbom_format not in {"cyclonedx", "spdx"}:
        return jsonify({"error": "SBOM format must be 'cyclonedx' or 'spdx'."}), 400

    deps, _counts = _query_dependencies(proj_id, None, "all")
    project = db.session.get(Project, proj_id) if proj_id else None
    proj_name = project.name.replace(" ", "-") if project else "hexguard-workspace"
    sbom_doc = generate_sbom(deps, project_name=proj_name, sbom_format=sbom_format)

    audit_service.record_audit_log(
        action="sbom_exported",
        entity_type="dependency",
        entity_id=sbom_format,
        project_id=proj_id,
        summary=f"Exported {sbom_format.upper()} SBOM with {len(deps)} dependencies",
    )
    filename = f"{proj_name}-{sbom_format}-sbom.json"
    return Response(
        json.dumps(sbom_doc, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@operations_bp.get("/api/dependencies/export")
def api_dependencies_export():
    """Export dependency security table as CSV or JSON."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    fmt = (request.args.get("format") or "csv").lower()
    deps, _counts = _query_dependencies(proj_id, None, "all")

    if fmt == "json":
        payload = [
            {
                "package_name": d.package_name,
                "ecosystem": d.ecosystem,
                "installed_version": d.installed_version,
                "dependency_scope": d.dependency_scope,
                "is_vulnerable": d.is_vulnerable,
                "is_outdated": d.is_outdated,
                "severity": d.severity,
                "fixed_version": d.fixed_version,
                "latest_version": d.latest_version,
                "cve_ids": _safe_json_list(d.cve_ids_json),
                "manifest_path": d.manifest_path,
            }
            for d in deps
        ]
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="hexguard-dependencies.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Package",
            "Ecosystem",
            "Installed Version",
            "Scope",
            "Classification",
            "Severity",
            "Fixed Version",
            "Latest Version",
            "CVEs",
            "Manifest",
        ]
    )
    for d in deps:
        if d.is_vulnerable:
            classification = "Vulnerable"
        elif d.is_outdated:
            classification = "Outdated Only"
        else:
            classification = "Current"
        writer.writerow(
            [
                d.package_name,
                d.ecosystem,
                d.installed_version,
                d.dependency_scope,
                classification,
                d.severity,
                d.fixed_version or "",
                d.latest_version or "",
                ";".join(_safe_json_list(d.cve_ids_json)),
                d.manifest_path,
            ]
        )

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="hexguard-dependencies.csv"'},
    )


# ---------------------------------------------------------------------------
# Manual Code Review Assistance
# ---------------------------------------------------------------------------


@operations_bp.get("/manual-review")
def manual_review_page():
    """Interactive 13-domain Manual Code Review checklist and finding logger."""
    proj_id = _parse_int_arg(request.args.get("project_id"))
    status = request.args.get("status") or None
    domain = request.args.get("domain") or None
    reviews = manual_review_service.list_manual_reviews(
        project_id=proj_id,
        status=status,
        domain=domain,
    )
    projects = project_service.list_projects()
    scans = Scan.query.order_by(Scan.created_at.desc()).limit(30).all()

    domain_counts: dict[str, int] = {}
    for rev in reviews:
        domain_counts[rev.checklist_domain] = domain_counts.get(rev.checklist_domain, 0) + 1

    return render_template(
        "manual_review.html",
        active_nav="manual_review",
        checklist=manual_review_service.MANUAL_REVIEW_CHECKLIST,
        domain_counts=domain_counts,
        reviews=reviews,
        projects=projects,
        scans=scans,
        valid_review_statuses=sorted(manual_review_service.VALID_REVIEW_STATUSES),
        filters={"project_id": proj_id, "status": status or "", "domain": domain or ""},
    )


def _extract_manual_review_payload(data: dict[str, Any]) -> tuple[int, str, str]:
    project_id = _parse_int_arg(str(data.get("project_id") or ""))
    if project_id is None:
        raise ValueError("Please select a project for the manual review.")
    domain = str(data.get("checklist_domain") or "").strip()
    if not domain:
        raise ValueError("Checklist domain is required.")
    title = str(data.get("title") or "").strip()
    if not title:
        raise ValueError("Review finding title is required.")
    return project_id, domain, title


@operations_bp.post("/api/manual-reviews")
def api_create_manual_review():
    """Create a manual code review entry and optional linked Finding (provenance=manual)."""
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        project_id, domain, title = _extract_manual_review_payload(data)
        review = manual_review_service.create_manual_review(
            project_id=project_id,
            checklist_domain=domain,
            title=title,
            severity=str(data.get("severity") or "Medium"),
            scan_id=_parse_int_arg(str(data.get("scan_id") or "")),
            file_path=(data.get("file_path") or "").strip() or None,
            line_number=_parse_int_arg(str(data.get("line_number") or "")),
            technical_explanation=str(data.get("technical_explanation") or ""),
            recommendation=str(data.get("recommendation") or ""),
            cwe_id=(data.get("cwe_id") or "").strip() or None,
            review_status=str(data.get("review_status") or "Reviewed"),
            evidence_snippet=data.get("evidence_snippet"),
            reviewer_comments=data.get("reviewer_comments"),
            language=str(data.get("language") or "Manual Review"),
            create_finding=str(data.get("create_finding", "true")).lower() in {"true", "1", "yes", "on"},
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return (
        jsonify(
            {
                "id": review.id,
                "title": review.title,
                "review_status": review.review_status,
                "linked_finding_id": review.linked_finding_id,
            }
        ),
        201,
    )


@operations_bp.post("/api/manual-reviews/<int:review_id>/update")
def api_update_manual_review(review_id: int):
    """Update status, comments, or recommendation on an existing manual review."""
    data = request.get_json(silent=True) or {}
    try:
        review = manual_review_service.update_manual_review(
            review_id,
            review_status=data.get("review_status"),
            reviewer_comments=data.get("reviewer_comments"),
            recommendation=data.get("recommendation"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if review is None:
        return jsonify({"error": "Manual review record not found."}), 404
    return jsonify({"id": review.id, "review_status": review.review_status})


# ---------------------------------------------------------------------------
# Security Rules Management
# ---------------------------------------------------------------------------


def _serialize_rule(rule: ScannerRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "rule_id": rule.rule_id,
        "name": rule.name,
        "engine_name": rule.engine_name,
        "language": rule.language,
        "category": rule.category,
        "severity": rule.severity,
        "cwe_id": rule.cwe_id,
        "owasp_category": rule.owasp_category,
        "is_enabled": rule.is_enabled,
        "is_custom": rule.is_custom,
        "is_supported": rule.is_supported,
    }


@operations_bp.get("/rules")
def rules_page():
    """Render searchable, filterable Security Rules console with custom rule creator."""
    search = request.args.get("search") or None
    language = request.args.get("language") or None
    category = request.args.get("category") or None
    engine_name = request.args.get("engine_name") or None

    rules = rule_service.list_rules(
        search=search,
        language=language,
        category=category,
        engine_name=engine_name,
    )
    all_rules = rule_service.list_rules()
    categories = sorted({r.category for r in all_rules if r.category})
    engines = ScannerEngine.query.order_by(ScannerEngine.display_name.asc()).all()
    rule_views = [
        {"obj": r, "references": _safe_json_list(r.references_json)}
        for r in rules
    ]

    return render_template(
        "rules.html",
        active_nav="rules",
        rules=rule_views,
        categories=categories,
        engines=engines,
        filters={
            "search": search or "",
            "language": language or "",
            "category": category or "",
            "engine_name": engine_name or "",
        },
    )


@operations_bp.post("/api/rules/<int:rule_db_id>/toggle")
def api_toggle_rule(rule_db_id: int):
    data = request.get_json(silent=True) or {}
    if "is_enabled" not in data:
        existing = db.session.get(ScannerRule, rule_db_id)
        desired = not existing.is_enabled if existing else True
    else:
        desired = bool(data["is_enabled"])
    rule = rule_service.toggle_rule(rule_db_id, desired)
    if rule is None:
        return jsonify({"error": "Rule not found."}), 404
    return jsonify(_serialize_rule(rule))


@operations_bp.post("/api/rules/<int:rule_db_id>/severity")
def api_update_rule_severity(rule_db_id: int):
    data = request.get_json(silent=True) or {}
    try:
        rule = rule_service.update_rule_severity(rule_db_id, str(data.get("severity") or ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if rule is None:
        return jsonify({"error": "Rule not found."}), 404
    return jsonify(_serialize_rule(rule))


@operations_bp.post("/api/rules/custom")
def api_create_custom_rule():
    data = request.get_json(silent=True) or request.form
    yaml_text = str(data.get("yaml_text") or "")
    try:
        rule = rule_service.create_custom_rule(yaml_text)
    except RuleValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(_serialize_rule(rule)), 201
